/*
 * the Proxy-Authorization header sent to an http proxy must be the base64
 * of "user:pass" also when they contain bytes >= 0x80, like UTF-8 letters.
 *
 * the test plays the http proxy itself. use a config file with
 *     [ProxyList]
 *     http 127.0.0.1 18080 user pässwörd
 * (the password in UTF-8) and run
 *     proxychains4 -f http_auth.conf ./test_http_auth 18080
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>

/* base64 of "user:p\xc3\xa4ssw\xc3\xb6rd" */
#define EXPECTED "Proxy-Authorization: Basic dXNlcjpww6Rzc3fDtnJk\r\n"

static int serve(int lsock) {
	char req[2048];
	size_t len = 0;
	ssize_t n;
	int sock, ok;

	if((sock = accept(lsock, NULL, NULL)) == -1) {
		perror("accept");
		return 0;
	}
	while(len < sizeof(req) - 1 && (n = read(sock, req + len, sizeof(req) - 1 - len)) > 0) {
		len += n;
		req[len] = 0;
		if(strstr(req, "\r\n\r\n")) break;
	}
	req[len] = 0;
	printf("request:\n%s", req);
	ok = strstr(req, EXPECTED) != NULL;
	printf("expected: %s", EXPECTED);
	fflush(stdout);
	write(sock, "HTTP/1.0 200 OK\r\n\r\n", 19);
	close(sock);
	return ok;
}

int main(int argc, char *argv[]) {
	struct sockaddr_in a = { .sin_family = AF_INET };
	int lsock, sock, status, one = 1;
	pid_t pid;

	if(argc < 2) {
		printf("Usage: %s port\n", argv[0]);
		return EXIT_FAILURE;
	}
	a.sin_port = htons(atoi(argv[1]));
	inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
	if((lsock = socket(AF_INET, SOCK_STREAM, 0)) == -1 ||
	   setsockopt(lsock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == -1 ||
	   bind(lsock, (struct sockaddr *)&a, sizeof(a)) == -1 ||
	   listen(lsock, 1) == -1) {
		perror("listen");
		return EXIT_FAILURE;
	}
	if((pid = fork()) == 0)
		_exit(serve(lsock) ? EXIT_SUCCESS : EXIT_FAILURE);
	close(lsock);

	/* any address, the proxy doesn't connect anywhere */
	a.sin_port = htons(80);
	inet_pton(AF_INET, "10.0.0.1", &a.sin_addr);
	sock = socket(AF_INET, SOCK_STREAM, 0);
	if(connect(sock, (struct sockaddr *)&a, sizeof(a)) == -1)
		perror("connect");
	close(sock);

	waitpid(pid, &status, 0);
	if(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS) {
		printf("OK\n");
		return EXIT_SUCCESS;
	}
	printf("FAIL\n");
	return EXIT_FAILURE;
}
