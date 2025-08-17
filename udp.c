#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

int main(int argc, char *argv[]) {

  int socket_out = socket(AF_INET, SOCK_DGRAM, 0);

  printf("Socket: %d\n", socket_out);
  const char *message = "Hey there!";

  struct sockaddr_in addr_out;
  addr_out.sin_family = AF_INET;
  addr_out.sin_port = htons(11131);
  addr_out.sin_addr.s_addr = inet_addr("192.168.0.3");

  sendto(socket_out, message, strlen(message), 0, (struct sockaddr *)&addr_out,
         sizeof(addr_out));

  return 0;
}
