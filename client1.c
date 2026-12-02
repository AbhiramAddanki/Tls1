#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define SERVER_IP "127.0.0.1"
#define SERVER_NAME "localhost"
#define PORT 4443
#define SIZE 1024

int tls_read_line(SSL *ssl, char *buf, int size)
{
    int i = 0;
    while (i < size - 1) {
        char ch;
        int n = SSL_read(ssl, &ch, 1);
        if (n <= 0)
            return n;
        if (ch == '\n')
            break;
        buf[i++] = ch;
    }
    buf[i] = '\0';
    return i;
}

int tls_write_all(SSL *ssl, const char *msg)
{
    int len = (int)strlen(msg);
    int sent = 0;
    while (sent < len) {
        int n = SSL_write(ssl, msg + sent, len - sent);
        if (n <= 0)
            return 0;
        sent += n;
    }
    return 1;
}

int main(void)
{
    int sock;
    struct sockaddr_in addr;
    SSL_CTX *ctx;
    SSL *ssl;
    char buffer[SIZE];

    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) ||
        SSL_CTX_load_verify_locations(ctx, "server.crt", NULL) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("socket");
        SSL_CTX_free(ctx);
        return 1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    if (inet_pton(AF_INET, SERVER_IP, &addr.sin_addr) != 1) {
        fprintf(stderr, "Invalid server IP.\n");
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, sock) != 1 ||
        SSL_set_tlsext_host_name(ssl, SERVER_NAME) != 1 ||
        SSL_set1_host(ssl, SERVER_NAME) != 1) {
        ERR_print_errors_fp(stderr);
        if (ssl) SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("Performing TLS handshake...\n");
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "TLS handshake or certificate verification failed:\n");
        ERR_print_errors_fp(stderr);
    } else {
        printf("TLS handshake successful.\n");
        printf("TLS version: %s\n", SSL_get_version(ssl));
        printf("Cipher suite: %s\n\n", SSL_get_cipher(ssl));

        while (1) {
            printf("Enter message (or 'exit' to quit): ");
            fflush(stdout);
            if (!fgets(buffer, sizeof(buffer), stdin))
                break;

            buffer[strcspn(buffer, "\n")] = '\0';
            strcat(buffer, "\n");

            if (!tls_write_all(ssl, buffer)) {
                ERR_print_errors_fp(stderr);
                break;
            }

            if (strcmp(buffer, "exit\n") == 0) {
                printf("Closing chat.\n");
                break;
            }

            int n = tls_read_line(ssl, buffer, sizeof(buffer));
            if (n <= 0) {
                printf("Server disconnected.\n");
                break;
            }

            printf("Server says: %s\n", buffer);
            if (strcmp(buffer, "exit") == 0) {
                printf("Server requested to close the chat.\n");
                break;
            }
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(ctx);
    return 0;
}
