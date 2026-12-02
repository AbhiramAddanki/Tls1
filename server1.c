#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define PORT 4443
#define SIZE 1024

/* Read one newline-terminated message from the TLS connection. */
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

/* Send the complete message, including its newline. */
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
    int server_fd, client_fd, opt = 1;
    struct sockaddr_in addr;
    SSL_CTX *ctx;
    SSL *ssl;
    char buffer[SIZE];

    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) ||
        SSL_CTX_use_certificate_file(ctx, "server.crt", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, "server.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        SSL_CTX_free(ctx);
        return 1;
    }

    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(server_fd, 5) < 0) {
        perror("bind/listen");
        close(server_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("TLS server listening on port %d...\n", PORT);
    client_fd = accept(server_fd, NULL, NULL);
    if (client_fd < 0) {
        perror("accept");
        close(server_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, client_fd) != 1) {
        ERR_print_errors_fp(stderr);
        if (ssl) SSL_free(ssl);
        close(client_fd);
        close(server_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("Performing TLS handshake...\n");
    if (SSL_accept(ssl) != 1) {
        fprintf(stderr, "TLS handshake failed:\n");
        ERR_print_errors_fp(stderr);
    } else {
        printf("TLS handshake successful.\n");
        printf("TLS version: %s\n", SSL_get_version(ssl));
        printf("Cipher suite: %s\n\n", SSL_get_cipher(ssl));

        while (1) {
            int n = tls_read_line(ssl, buffer, sizeof(buffer));
            if (n <= 0) {
                printf("Client disconnected.\n");
                break;
            }

            printf("Client says: %s\n", buffer);
            if (strcmp(buffer, "exit") == 0) {
                printf("Client requested to close the chat.\n");
                break;
            }

            printf("Enter reply (or 'exit' to quit): ");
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
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(client_fd);
    close(server_fd);
    SSL_CTX_free(ctx);
    return 0;
}
