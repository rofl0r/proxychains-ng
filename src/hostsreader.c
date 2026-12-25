#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "common.h"

/*
   simple reader for /etc/hosts
   it only supports comments, blank lines and lines consisting of an ipv4
   address followed by one or more hostnames.
   this is required so we can return entries from the host db without messing up the
   non-thread-safe state of libc's gethostent().

*/

#define BLANKS " \t\r\n\v\f"

struct hostsreader {
	FILE *f;
	char *line, *rest;
	size_t linesize;
	char* ip, *name;
};

int hostsreader_open(struct hostsreader *ctx) {
	memset(ctx, 0, sizeof *ctx);
	if(!(ctx->f = fopen("/etc/hosts", "r"))) return 0;
	return 1;
}

void hostsreader_close(struct hostsreader *ctx) {
	free(ctx->line);
	fclose(ctx->f);
}

/* returns one ip/name pair per call, i.e. a line with n names is returned n times */
int hostsreader_get(struct hostsreader *ctx) {
	while(1) {
		if(ctx->ip && (ctx->name = strtok_r(NULL, BLANKS, &ctx->rest))) return 1;
		if(getline(&ctx->line, &ctx->linesize, ctx->f) == -1) return 0;
		ctx->line[strcspn(ctx->line, "#")] = 0;
		ctx->ip = strtok_r(ctx->line, BLANKS, &ctx->rest);
		if(ctx->ip && !pc_isnumericipv4(ctx->ip)) ctx->ip = NULL;
	}
}

char* hostsreader_get_ip_for_name(const char* name, char* buf, size_t bufsize) {
	struct hostsreader ctx;
	char *res = 0;
	if(!hostsreader_open(&ctx)) return 0;
	while(hostsreader_get(&ctx)) {
		if(!strcasecmp(ctx.name, name)) {
			snprintf(buf, bufsize, "%s", ctx.ip);
			res = buf;
			break;
		}
	}
	hostsreader_close(&ctx);
	return res;
}

#include "ip_type.h"
#include <netinet/in.h>
#include <sys/socket.h>
#include <arpa/inet.h>
ip_type4 hostsreader_get_numeric_ip_for_name(const char* name) {
	char *hres;
	char buf[320];
	if((hres = hostsreader_get_ip_for_name(name, buf, sizeof buf))) {
		struct in_addr c;
		if(!inet_aton(hres, &c)) return IPT4_INVALID;
		ip_type4 res;
		memcpy(res.octet, &c.s_addr, 4);
		return res;
	} else return IPT4_INVALID;
}

#ifdef HOSTSREADER_TEST
#include "common.c"
int main(int a, char**b) {
	char buf[256];
	if(a != 2) return 1;
	char * ret = hostsreader_get_ip_for_name(b[1], buf, sizeof buf);
	printf("%s\n", ret ? ret : "null");
}
#endif
