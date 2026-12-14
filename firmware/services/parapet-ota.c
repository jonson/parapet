/* Detached slot update worker and post-boot application health checks. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/time.h>

static int probe(int port, const char *request, const char *expected)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct timeval timeout = {5, 0};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) ||
        connect(fd, (struct sockaddr *)&addr, sizeof addr)) return 1;
    FILE *stream = fdopen(fd, "r");
    char line[128];
    int ok = stream && send(fd, request, strlen(request), MSG_NOSIGNAL) == (ssize_t)strlen(request)
             && fgets(line, sizeof line, stream) && !strncmp(line, expected, strlen(expected));
    if (stream) fclose(stream); else close(fd);
    return !ok;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "health"))
        return probe(80, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n", "HTTP/1.1 200 ") ||
               probe(554, "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n", "RTSP/1.0 200 ");
    if (argc == 2 && !strcmp(argv[1], "detach")) {
        /* The caller already redirected all standard descriptors to RAM or /dev/null. */
        pid_t pid = fork();
        if (pid < 0) return 1;
        if (pid) return 0;
        if (setsid() < 0) return 1;
        signal(SIGHUP, SIG_IGN);
        execl("/bin/sh", "sh", "./ota-stage.sh", "flash", (char *)NULL);
    }
    return 1;
}
