import socket
from datetime import datetime
from urllib.parse import urlparse
import select
import sys
import re
from pathlib import Path


# Parses a URL into [host, port, path]
def parseUrl(message):
    hostInfo = urlparse(message)
    port = 80
    if hostInfo.netloc:
        if ":" in hostInfo.netloc:
            wholeUrl = hostInfo.netloc.split(":")
            hostUrl = wholeUrl[0]
            port = int(wholeUrl[1])
        else:
            hostUrl = hostInfo.netloc
        path = hostInfo.path
        return [hostUrl, port, path]
    else:
        print("HostInfo is bad")
        return None


# Parses the client request line (e.g. GET /path HTTP/1.1)
def parseResponseintoHashNotFromOrigin(firstLine, messageDict):
    method, url, version = firstLine
    messageDict.update({"Req": method, "HTTPVersion": version})

    if method == "CONNECT":
        return messageDict

    try:
        messageDict["url"] = parseUrl(url)
        return messageDict
    except ValueError as e:
        print(f"URL parsing failed: {e}")
        ValueError("Can't parse starting line from origin")
        return None


# Parses the server response line (e.g. HTTP/1.1 200 OK)
def parseResponseintoHashFromOrigin(firstLine, messageDict):
    messageDict.update(
        {
            "HTTPVersion": firstLine[0],
            "ErrorCode": firstLine[1],
            "ResponseMessage": firstLine[2],
        }
    )
    return messageDict


# Parses an HTTP message into a dictionary of headers and payload
def parseResponseintoHash(data, fromOrigin):
    parts = data.split("\r\n\r\n", 1)
    if len(parts) == 2:
        receivedHeader, payload = parts
    else:
        receivedHeader = parts[0]
        payload = ""
    splitHeader = receivedHeader.splitlines()
    messageDict = {}
    messageDict.update({"Port": 80, "FirstLine": splitHeader[0]})
    firstLine = splitHeader[0].split(" ", 2)
    # parsing the header
    if len(firstLine) < 3:
        print("Invalid Request Line")
        return None
    messageDict = (
        parseResponseintoHashFromOrigin(firstLine, messageDict)
        if fromOrigin
        else parseResponseintoHashNotFromOrigin(firstLine, messageDict)
    )
    if not messageDict:
        return None

    messageDict = hashHeaders(splitHeader, messageDict)

    messageDict["Payload"] = payload
    # print(f"\nTHIS IS THE PAYLOAD: \n {messageDict['Payload']}")
    return messageDict


# Parses headers into a dictionary and handles the Keep-Alive timeout from client server
def hashHeaders(splitHeader, messageDict):
    messageDict["KeepAliveTimeout"] = KEEP_ALIVE_TIMEOUT
    # Creates a hash table dictionary for key value pairs.
    for index, line in enumerate(splitHeader):
        if index == 0 or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if key.lower() == "host":
            if ":" in val:
                host, port = val.split(":", 1)
                messageDict["Host"] = host
                messageDict["Port"] = int(port)
            else:
                messageDict["Host"] = val
        elif key.lower() == "keep-alive":
            match = re.search(r"timeout=(\d+)", val, re.IGNORECASE)
            if match:
                messageDict["KeepAliveTimeout"] = int(match.group(1))
        else:
            messageDict[key] = val
    messageDict["CacheHit"] = "-"
    return messageDict


# Parses the client message and prepares it headers for forwarding
def parseMsgFromClient(data):
    messageDict = parseResponseintoHash(data.decode(), False)
    headerAndMessageDict = generateHeader(messageDict, True)
    if not headerAndMessageDict or not messageDict:
        return None
    # Create Message
    # print(f"THIS IS SENT {messageDict['Header']}")
    return headerAndMessageDict


# Builds the HTTP header string from the parsed dictionary.
def generateHeader(messageDict, fromOrigin):
    if messageDict == None:
        return None
    # print(messageDict)
    if fromOrigin:
        if messageDict["Req"] == "CONNECT":
            file = "/"
        else:
            file = f"{messageDict['url'][2]}"
        header = f"{messageDict['Req']} {file} {messageDict['HTTPVersion']}\r\n"

        if messageDict["Port"] == 80:
            header += f"Host: {messageDict['Host']}\r\n"
        else:
            header += f"Host: {messageDict['Host']}:{messageDict['Port']}\r\n"
    else:
        header = f"{messageDict['HTTPVersion']} {messageDict['ErrorCode']} {messageDict['ResponseMessage']}\r\n"

    if fromOrigin:
        header += f"Connection: close\r\n"
    # Creating the header fields using the dictionary of key value pairs.
    for key, value in messageDict.items():
        if key in (
            "url",
            "Req",
            "HTTPVersion",
            "Port",
            "Host",
            "Connection",
            "Proxy-Connection",
            "ErrorCode",
            "ResponseMessage",
            "KeepAliveTimeout",
            "CacheHit",
            "Payload",
        ):
            continue

        if key == "Via":
            if "z5421781" not in value:
                value += "z5421781"
            if "1.1" not in value:
                value += "1.1"
        header += f"{key}: {value}\r\n"
    header += "Via: 1.1 z5421781\r\n"
    header += f"\r\n"

    messageDict["Header"] = header

    return messageDict


# Turns the proxy server into a "client" and connects it to the origin server. Essentially, forwarding the request.
def becomeClient(message):
    requestType = message["Req"]
    skipBody = True if requestType == "HEAD" else False
    serverHost, serverPort, sentMessage = (
        message["Host"],
        message["Port"],
        message["Header"],
    )
    if serverHost == PROXY_HOST and serverPort == PROXY_PORT:
        return (421, "proxy address")
    if requestType == "POST":
        sentMessage += message["Payload"]

    serverAddress = (serverHost, serverPort)
    receivedMessage = b""
    errorCode = b""

    # Checking if client requested a CONNECT request.
    if requestType == "CONNECT":
        if int(serverPort) == 443:
            message["ErrorCode"] = 200
            return ("CONNECTED", message)
        else:
            return ("400", message)

    storeInCache = False
    cacheKey = (
        f"{message['Req']} {message['url'][0]}:{message['url'][1]}{message['url'][2]}"
    )
    if requestType == "GET":
        if cacheKey in PROXY_CACHE:
            message["FullMessage"] = PROXY_CACHE[cacheKey]
            message["CacheHit"] = "H"
            message["ErrorCode"] = 200
            return (200, message)
        else:
            storeInCache = True

    # Connecting to origin server and forwarding the client request.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as clientSocket:
            clientSocket.settimeout(int(message["KeepAliveTimeout"]))
            clientSocket.connect(serverAddress)

            clientSocket.sendall(sentMessage.encode())

            while b"\r\n\r\n" not in receivedMessage:
                data = clientSocket.recv(MAX_OBJECT_SIZE)
                if not data:
                    break
                receivedMessage += data

            headerBytes, body = receivedMessage.split(b"\r\n\r\n", 1)
            headerText = headerBytes.decode()
            headers = headerText.splitlines()
            headerDict = {}
            if errorCode:
                clientSocket.close()

            contentLength = 0
            transferEncoding = False

            statusLine = headers[0]
            if "204" in statusLine or "304" in statusLine:
                skipBody = True
            # finds if content length and transfer encoding are present.
            for header in headers:
                if ":" in header:
                    key, val = header.split(":", 1)
                    key = key.strip()
                    val = val.strip()
                    headerDict[key] = val
                    if key.lower() == "content-length":
                        try:
                            contentLength = int(val)
                        except ValueError:
                            contentLength = 0
                    elif key.lower() == "transfer-encoding":
                        transferEncoding = True
            if skipBody:
                body = b""

            # Reads the body if it is required.
            if contentLength and not skipBody:
                while len(body) < contentLength:
                    body += clientSocket.recv(MAX_OBJECT_SIZE)
                finalBody = body[:contentLength]
            elif transferEncoding and not skipBody:
                while True:
                    try:
                        chunk = clientSocket.recv(MAX_OBJECT_SIZE)
                        if not chunk:
                            break
                        body += chunk
                    except socket.timeout:
                        break
                finalBody = body
            else:
                finalBody = body

    # catching common errors
    except socket.gaierror:
        return (502, "could not resolve")
    except ConnectionRefusedError:
        return (502, "connection refused")
    except socket.timeout:
        return (504, "timed out")
    except OSError:
        return (502, "closed unexpectedly")

    # parsing and formatting the request.
    messageDict = parseResponseintoHash(headerText, True)
    messageDict = generateHeader(messageDict, False)
    if not messageDict:
        return None

    # Checks cache and deletes from cache if the cache size is too big
    if storeInCache:
        messageDict["CacheHit"] = "M"
        sizeOfBody = len(finalBody)
        if sizeOfBody < MAX_OBJECT_SIZE:
            while len(PROXY_CACHE) + sizeOfBody > MAX_CACHE_SIZE:
                del PROXY_CACHE[next(iter(PROXY_CACHE))]
            PROXY_CACHE[cacheKey] = messageDict["Header"].encode() + finalBody

    messageDict["FullMessage"] = messageDict["Header"].encode() + finalBody
    return (messageDict["ErrorCode"], messageDict)


# Logs server activity in a standard format
def logServer(firstLine, cacheHit, errCode, payloadSize):
    now = datetime.now().astimezone()
    formattedDate = now.strftime("[%d/%b/%Y:%H:%M:%S %z]")
    print(
        f'{PROXY_HOST} {PROXY_PORT} {cacheHit} {formattedDate} "{firstLine}" {str(errCode)} {str(payloadSize)}'
    )


# Logs errors in a standard type and send to the client.
def sendErrorArch(conn, errCode, errMsg, bodyMsg, firstLine):
    response = (
        f"HTTP/1.1 {str(errCode)} {errMsg}\r\n"
        f"Content-Length: {len(bodyMsg) + 2}\r\n"
        "Connection: close\r\n"
        "\r\n"
        f"{bodyMsg}\r\n"
    )
    conn.sendall(response.encode())
    logServer(firstLine, "-", errCode, len(bodyMsg))


# Checks for error codes, and sends a proper response if needed. Logs transaction, and sends to client.
def isError(conn, errCode, message, errMsg=""):
    match str(errCode):
        case "CONNECTED":
            if int(message["Port"]) != 443:
                sendErrorArch(
                    conn,
                    400,
                    "Bad Request",
                    errMsg if errMsg else "invalid port",
                    message["FirstLine"],
                )
                return True
            return False
        case "400":
            sendErrorArch(
                conn,
                400,
                "Bad Request",
                errMsg if errMsg else "no host",
                message["FirstLine"],
            )
            return True
        case "421":
            sendErrorArch(
                conn,
                errCode,
                "Misdirected Request",
                errMsg if errMsg else "proxy address",
                message["FirstLine"],
            )
            return True
        case "502":
            sendErrorArch(
                conn,
                errCode,
                "Bad Gateway",
                errMsg if errMsg else "could not resolve",
                message["FirstLine"],
            )
            return True
        case "504":
            sendErrorArch(
                conn,
                errCode,
                "Bad Gateway",
                errMsg if errMsg else "timed out",
                message["FirstLine"],
            )
            return True
        case _:
            return False


# Handles client connection to the proxy
def becomeServer(conn):
    with conn:  # print(f"Connected by {addr}")
        alive = True
        while alive:
            # Use select to check if data is ready to be received
            ready = select.select([conn], [], [], KEEP_ALIVE_TIMEOUT)
            if ready[0]:
                data = conn.recv(MAX_OBJECT_SIZE)
            else:
                break

            if not data:
                # print("Received empty packet - closing connection.")
                break

            # print(f"Received: {data[:20]}")
            # Parse response from client
            msg = parseMsgFromClient(data)
            if not msg:
                break
            # check for common errors
            if "Host" not in msg["Header"]:
                isError(conn, 400, msg["FirstLine"], msg)
            result = becomeClient(msg)
            if not result:
                conn.sendall(b"data send failed")
                break
            message = result[1]
            if not message:
                return None
            if isinstance(message, str):
                isError(conn, result[0], msg, errMsg=message)
                break
            else:
                if isError(conn, result[0], message):
                    break
            # determine if client has sent a CONNECT request and handle correctly
            match str(result[0]):
                case "CONNECTED":
                    upstream = socket.create_connection(
                        (message["Host"], int(message["Port"])),
                        timeout=KEEP_ALIVE_TIMEOUT,
                    )
                    conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    logServer(msg["FirstLine"], "-", 200, 0)
                    sockets = [conn, upstream]
                    # act as a tunnel for both origin and client
                    while True:
                        rList, _, _ = select.select(sockets, [], [], KEEP_ALIVE_TIMEOUT)
                        if conn in rList:
                            data = conn.recv(MAX_OBJECT_SIZE)
                            if not data:
                                break
                            upstream.sendall(data)
                        if upstream in rList:
                            data = upstream.recv(MAX_OBJECT_SIZE)
                            if not data:
                                break
                            conn.sendall(data)
                    upstream.close()
                    break
                # Handles for
                case _:
                    conn.sendall(message["FullMessage"])
                    logServer(
                        msg["FirstLine"],
                        message["CacheHit"],
                        message["ErrorCode"],
                        len(message["Payload"]),
                    )
                    # Determine if connection should be closed
                    if re.search(b"Connection: close", data):
                        alive = False


def main():
    # define global variables
    global KEEP_ALIVE_TIMEOUT, MAX_OBJECT_SIZE, PROXY_PORT, PROXY_HOST, MAX_CACHE_SIZE, PROXY_CACHE
    if len(sys.argv) != 5:
        print(
            "Usage: python3 proxy.py <port> <timeout> <max_object_size> <max_cache_size>"
        )
        sys.exit()
    PROXY_HOST = "127.0.0.1"
    PROXY_PORT = int(sys.argv[1])
    KEEP_ALIVE_TIMEOUT = int(sys.argv[2])
    MAX_OBJECT_SIZE = int(sys.argv[3])
    MAX_CACHE_SIZE = int(sys.argv[4])
    if MAX_OBJECT_SIZE > MAX_CACHE_SIZE:
        print("Error: object size is greater than cache size")
        sys.exit()
    PROXY_CACHE = {}
    # start server to listen for client requests
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((PROXY_HOST, PROXY_PORT))
            s.listen()
            while True:
                conn, addr = s.accept()
                conn.setblocking(False)
                becomeServer(conn)
    except KeyboardInterrupt:
        print("\nProxy Shutting down")


if __name__ == "__main__":
    main()
