/*
 * test fork() while other threads use the table of the sockets connected
 * through a proxy reached through a unix domain socket ("unix:" in
 * [ProxyList]).
 *
 * four threads call getpeername() in a loop on such a socket (which takes
 * the lock of the table), while the main thread forks; each child calls
 * getpeername() on it too. if the lock is not released around fork(), a
 * child can inherit it locked and hang.
 *
 *     gcc -pthread -o test_unix_proxy_fork test_unix_proxy_fork.c
 *     proxychains4 -f unix.conf ./test_unix_proxy_fork example.com 80 [forks]
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <signal.h>
#include <pthread.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netdb.h>

static int fd;

static void *spin(void *arg)
{
	struct sockaddr_storage ss;
	socklen_t len;
	(void) arg;
	for (;;) { len = sizeof(ss); getpeername(fd, (struct sockaddr *) &ss, &len); }
	return NULL;
}

int main(int argc, char *argv[])
{
	struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *res;
	int i, n = argc > 3 ? atoi(argv[3]) : 2000, hung = 0;
	pthread_t t[4];
	if (argc < 3) {
		printf("Usage: %s host port [forks]\n", argv[0]);
		return 1;
	}
	if (getaddrinfo(argv[1], argv[2], &hints, &res)) return 1;
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(fd, res->ai_addr, res->ai_addrlen)) { perror("connect"); return 1; }
	for (i = 0; i < 4; i++) pthread_create(&t[i], NULL, spin, NULL);
	for (i = 0; i < n && !hung; i++) {
		pid_t pid = fork();
		if (pid == 0) {
			struct sockaddr_storage ss;
			socklen_t len = sizeof(ss);
			getpeername(fd, (struct sockaddr *) &ss, &len);
			_exit(ss.ss_family == AF_INET ? 0 : 2);
		}
		int st, k;
		for (k = 0; k < 200 && waitpid(pid, &st, WNOHANG) == 0; k++) usleep(10000);
		if (k == 200) { printf("FAIL: child %d of %d hung (deadlock)\n", i + 1, n); kill(pid, SIGKILL); waitpid(pid, &st, 0); hung = 1; }
	}
	if (!hung) printf("PASS: %d forks, no child hung\n", n);
	return hung;
}
