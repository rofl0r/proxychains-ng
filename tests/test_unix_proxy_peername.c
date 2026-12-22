/*
 * test getpeername() / getsockname() on a socket connected through a proxy
 * reached through a unix domain socket ("unix:" in [ProxyList]).
 *
 * connect_proxy_chain() dup2()s the AF_UNIX socket connected to the proxy
 * over the application's TCP socket. without the getpeername/getsockname
 * hooks, both return an AF_UNIX address, and programs asking for the peer
 * address fail, e.g. perl's LWP (GET https://...):
 *     500 getnameinfo - ai_family not supported
 * or perl's IO::Socket::INET peerhost:
 *     Bad arg length for Socket::unpack_sockaddr_in, length is 57, should be 16
 *
 * start a SOCKS proxy on a unix socket, e.g.
 *     ssh -N -o StreamLocalBindMask=0177 -D /tmp/socks.sock relay
 * use a config file with
 *     [ProxyList]
 *     socks5 unix:/tmp/socks.sock
 * and run
 *     proxychains4 -f unix.conf ./test_unix_proxy_peername example.com 80 [/tmp/socks.sock]
 *
 * expected: getpeername() and getsockname() return an address of the family
 * passed to connect(), and getnameinfo() works on both; with a unix: proxy,
 * getpeername() gives back the address passed to connect(). a direct run
 * and a run with a TCP proxy must pass as well.
 *
 * with the path of the proxy's socket as third argument, the fd is then
 * reused for a connection of the application itself to that socket: its
 * getpeername() must give the real AF_UNIX address, not the one recorded
 * for the previous socket of that fd.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <netdb.h>

static int failed;

static void check(int ok, const char *what)
{
	printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) failed = 1;
}

static const char *family(int fam)
{
	return fam == AF_INET ? "AF_INET" : fam == AF_INET6 ? "AF_INET6" :
	       fam == AF_UNIX ? "AF_UNIX" : "other";
}

int main(int argc, char *argv[])
{
	struct addrinfo hints, *res;
	struct sockaddr_storage ss;
	socklen_t sslen;
	char host[NI_MAXHOST], serv[NI_MAXSERV], msg[NI_MAXHOST + 64];
	int fd, ret;

	if (argc < 3) {
		printf("Usage: %s host port [unix_proxy_path]\n", argv[0]);
		return 1;
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if ((ret = getaddrinfo(argv[1], argv[2], &hints, &res))) {
		fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(ret));
		return 1;
	}

	fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
	if (fd < 0) { perror("socket"); return 1; }
	if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) { perror("connect"); return 1; }

	sslen = sizeof(ss);
	ret = getpeername(fd, (struct sockaddr *) &ss, &sslen);
	snprintf(msg, sizeof(msg), "getpeername() returns %s (%s)", ret ? "an error" : "0", family(ss.ss_family));
	check(ret == 0 && ss.ss_family == res->ai_family, msg);
	/* with a unix: proxy, the address passed to connect(); with a TCP proxy,
	   the address of the proxy, as before */
	printf("INFO: getpeername() %s the address passed to connect()\n",
	       ret == 0 && sslen == res->ai_addrlen && !memcmp(&ss, res->ai_addr, sslen) ? "gives" : "does not give");

	ret = getnameinfo((struct sockaddr *) &ss, sslen, host, sizeof(host), serv, sizeof(serv),
	                  NI_NUMERICHOST | NI_NUMERICSERV);
	snprintf(msg, sizeof(msg), "getnameinfo() on the peer address: %s", ret ? gai_strerror(ret) : host);
	check(ret == 0, msg);

	sslen = sizeof(ss);
	ret = getsockname(fd, (struct sockaddr *) &ss, &sslen);
	snprintf(msg, sizeof(msg), "getsockname() returns %s (%s)", ret ? "an error" : "0", family(ss.ss_family));
	check(ret == 0 && ss.ss_family == res->ai_family, msg);

	ret = getnameinfo((struct sockaddr *) &ss, sslen, host, sizeof(host), serv, sizeof(serv),
	                  NI_NUMERICHOST | NI_NUMERICSERV);
	snprintf(msg, sizeof(msg), "getnameinfo() on the local address: %s", ret ? gai_strerror(ret) : host);
	check(ret == 0, msg);

	/* the connection must still work */
	snprintf(msg, sizeof(msg), "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", argv[1]);
	ret = send(fd, msg, strlen(msg), 0) == (ssize_t) strlen(msg) && read(fd, host, 12) == 12 &&
	      !memcmp(host, "HTTP/1.", 7);
	check(ret, "HTTP request through the socket");

	close(fd);
	freeaddrinfo(res);

	if (argc > 3) {
		struct sockaddr_un un = { .sun_family = AF_UNIX };
		int fd2 = socket(AF_UNIX, SOCK_STREAM, 0);
		if (fd2 < 0) { perror("socket"); return 1; }
		snprintf(un.sun_path, sizeof(un.sun_path), "%s", argv[3]);
		if (connect(fd2, (struct sockaddr *) &un, sizeof(un)) < 0) { perror("connect"); return 1; }
		printf("INFO: own connection to %s on fd %d (previous socket: fd %d)\n", argv[3], fd2, fd);
		sslen = sizeof(ss);
		ret = getpeername(fd2, (struct sockaddr *) &ss, &sslen);
		snprintf(msg, sizeof(msg), "getpeername() on it returns %s (%s)", ret ? "an error" : "0", family(ss.ss_family));
		check(ret == 0 && ss.ss_family == AF_UNIX, msg);
		close(fd2);
	}

	return failed;
}
