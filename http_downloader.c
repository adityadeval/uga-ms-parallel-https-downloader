/*
 * http_downloader.c
 *
 * Downloads one file over HTTPS in several parts at the same time.
 * Each part is fetched on its own TCP connection, inside its own TLS session,
 * with an HTTP Range request, by its own thread. The parts are then joined
 * into the output file in the right order.
 *
 * Usage: ./http_downloader -u HTTPS_URL -o OUTPUT_FILE -n NUM_CONNECTIONS
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <pthread.h>

#define HTTPS_PORT "443"
#define MAX_HEADER_SIZE 16384
#define READ_CHUNK_SIZE 16384
#define MAX_CONNECTIONS 64

/* Everything one thread needs to download one part of the file. */
struct Arguments_for_thread_function {
    const char *hst_name;
    const char *ip_address_destination;
    const char *path;
    const char *destination_file_name;
    SSL_CTX *ssl_ctx;
    int part;           /* index of this part, starting at 0 */
    long first_byte;    /* first byte of the range, inclusive */
    long last_byte;     /* last byte of the range, inclusive */
    int failed;         /* set to 1 by the thread if its part could not be downloaded */
};

/* Name of the temporary file that holds one part: part_<index>_<output file name>. */
static void part_file_name(char *name, size_t size, const char *destination_file_name, int part)
{
    snprintf(name, size, "part_%d_%s", part, destination_file_name);
}

/* Resolves the host name to an IPv4 address in dotted form. Returns 0 on success. */
static int get_ip_from_request(const char *hst_name, char *ip_address_destination, size_t size)
{
    struct addrinfo hints;
    struct addrinfo *dns_list;
    struct addrinfo *temp_itr;
    int found = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    int dns_result = getaddrinfo(hst_name, HTTPS_PORT, &hints, &dns_list);
    if (dns_result != 0) {
        fprintf(stderr, "DNS lookup failed for %s: %s\n", hst_name, gai_strerror(dns_result));
        return -1;
    }

    for (temp_itr = dns_list; temp_itr != NULL; temp_itr = temp_itr->ai_next) {
        int conv_flag = getnameinfo(temp_itr->ai_addr, temp_itr->ai_addrlen,
                                    ip_address_destination, size, NULL, 0, NI_NUMERICHOST);
        if (conv_flag == 0) {
            found = 0;
            break;
        }
    }

    freeaddrinfo(dns_list);
    return found;
}

/* Opens a TCP connection to port 443 of the given address. Returns the socket, or -1. */
static int create_and_open_tcp_socket(const char *ip_address_destination)
{
    int socket_number = socket(AF_INET, SOCK_STREAM, 0);
    if (socket_number < 0) {
        perror("socket");
        return -1;
    }

    struct sockaddr_in destination_address;
    memset(&destination_address, 0, sizeof(destination_address));
    destination_address.sin_family = AF_INET;
    destination_address.sin_port = htons(443);
    destination_address.sin_addr.s_addr = inet_addr(ip_address_destination);

    if (connect(socket_number, (struct sockaddr *) &destination_address, sizeof(destination_address)) == -1) {
        perror("connect");
        close(socket_number);
        return -1;
    }
    return socket_number;
}

/* Creates a TLS session on top of an open TCP socket and performs the handshake. */
static SSL *bind_socket_with_tls_session(const char *hst_name, int socket_number, SSL_CTX *ssl_ctx)
{
    SSL *conn = SSL_new(ssl_ctx);
    if (conn == NULL) {
        return NULL;
    }

    /* Server Name Indication: tells the server which site is wanted, before the HTTP request. */
    SSL_set_tlsext_host_name(conn, hst_name);
    /* Ask OpenSSL to check that the certificate really belongs to this host name. */
    SSL_set1_host(conn, hst_name);
    SSL_set_fd(conn, socket_number);

    if (SSL_connect(conn) != 1) {
        fprintf(stderr, "TLS handshake with %s failed\n", hst_name);
        ERR_print_errors_fp(stderr);
        SSL_free(conn);
        return NULL;
    }
    return conn;
}

/* Connects to the server and starts TLS. On success *socket_out holds the socket. */
static SSL *open_tls_connection(const char *hst_name, const char *ip_address_destination,
                                SSL_CTX *ssl_ctx, int *socket_out)
{
    int socket_number = create_and_open_tcp_socket(ip_address_destination);
    if (socket_number < 0) {
        return NULL;
    }

    SSL *conn = bind_socket_with_tls_session(hst_name, socket_number, ssl_ctx);
    if (conn == NULL) {
        close(socket_number);
        return NULL;
    }

    *socket_out = socket_number;
    return conn;
}

static void close_tls_connection(SSL *conn, int socket_number)
{
    SSL_shutdown(conn);
    SSL_free(conn);
    close(socket_number);
}

/* Sends the whole request, even if SSL_write takes it in more than one piece. */
static int send_request(SSL *conn, const char *request)
{
    size_t length = strlen(request);
    size_t sent = 0;

    while (sent < length) {
        int written = SSL_write(conn, request + sent, (int) (length - sent));
        if (written <= 0) {
            return -1;
        }
        sent += (size_t) written;
    }
    return 0;
}

/*
 * Reads from the connection until the blank line that ends the HTTP headers.
 * The headers end up in header_buffer as a string. Any bytes of the body that
 * arrived in the same read are left at the start of header_buffer + *body_offset,
 * and *body_bytes says how many there are. Returns 0 on success.
 */
static int read_http_headers(SSL *conn, char *header_buffer, size_t size, size_t *body_offset, size_t *body_bytes)
{
    size_t used = 0;

    while (used < size - 1) {
        int received = SSL_read(conn, header_buffer + used, (int) (size - 1 - used));
        if (received <= 0) {
            return -1;
        }
        used += (size_t) received;
        header_buffer[used] = '\0';

        char *end_of_headers = strstr(header_buffer, "\r\n\r\n");
        if (end_of_headers != NULL) {
            *body_offset = (size_t) (end_of_headers - header_buffer) + 4;
            *body_bytes = used - *body_offset;
            /* Cut the string after the headers, so that searches never run into the body. */
            end_of_headers[2] = '\0';
            return 0;
        }
    }
    return -1;
}

/* Status code of the response: 200, 206, 404, ... or -1 if the first line is not HTTP. */
static int http_status_code(const char *headers)
{
    int status = -1;
    if (sscanf(headers, "HTTP/%*d.%*d %d", &status) != 1) {
        return -1;
    }
    return status;
}

/*
 * Finds a header by name, whatever its upper and lower case, and returns a pointer
 * to its value, or NULL. Header names are case-insensitive in HTTP.
 */
static const char *find_header_value(const char *headers, const char *name)
{
    size_t name_length = strlen(name);
    const char *line = strstr(headers, "\r\n");

    while (line != NULL) {
        line += 2;
        if (strncasecmp(line, name, name_length) == 0 && line[name_length] == ':') {
            const char *value = line + name_length + 1;
            while (*value == ' ' || *value == '\t') {
                value++;
            }
            return value;
        }
        line = strstr(line, "\r\n");
    }
    return NULL;
}

/*
 * Reads the answer to the HEAD request. Returns the length of the file in bytes,
 * or -1 if the server did not send one. *accept_ranges is set to 1 if the server
 * says that it serves byte ranges.
 */
static long process_http_response(const char *headers, int *accept_ranges)
{
    const char *ac_flag = find_header_value(headers, "Accept-Ranges");
    const char *cl_flag = find_header_value(headers, "Content-Length");

    *accept_ranges = (ac_flag != NULL && strncasecmp(ac_flag, "bytes", 5) == 0);

    if (cl_flag == NULL || !isdigit((unsigned char) *cl_flag)) {
        return -1;
    }
    return atol(cl_flag);
}

/*
 * Thread function: downloads one byte range of the file on its own connection
 * and writes it to its own temporary file.
 */
static void *parallel_function(void *arguments)
{
    struct Arguments_for_thread_function *args = (struct Arguments_for_thread_function *) arguments;
    long part_length = args->last_byte - args->first_byte + 1;
    long written_total = 0;
    int socket_number = -1;
    char request[4096];
    char file_name[512];

    args->failed = 1;

    char *buffer = malloc(MAX_HEADER_SIZE > READ_CHUNK_SIZE ? MAX_HEADER_SIZE : READ_CHUNK_SIZE);
    if (buffer == NULL) {
        return NULL;
    }

    SSL *conn = open_tls_connection(args->hst_name, args->ip_address_destination, args->ssl_ctx, &socket_number);
    if (conn == NULL) {
        free(buffer);
        return NULL;
    }

    snprintf(request, sizeof(request),
             "GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=%ld-%ld\r\nUser-Agent: http_downloader/1.0\r\nConnection: close\r\n\r\n",
             args->path, args->hst_name, args->first_byte, args->last_byte);

    part_file_name(file_name, sizeof(file_name), args->destination_file_name, args->part);
    FILE *fptr = fopen(file_name, "wb");

    size_t body_offset = 0;
    size_t body_bytes = 0;

    if (fptr == NULL) {
        perror(file_name);
    } else if (send_request(conn, request) != 0) {
        fprintf(stderr, "part %d: could not send the request\n", args->part);
    } else if (read_http_headers(conn, buffer, MAX_HEADER_SIZE, &body_offset, &body_bytes) != 0) {
        fprintf(stderr, "part %d: no HTTP response\n", args->part);
    } else if (http_status_code(buffer) != 206) {
        /* 206 Partial Content is the only answer that carries exactly the range that was asked for. */
        fprintf(stderr, "part %d: server answered %d instead of 206 Partial Content\n", args->part, http_status_code(buffer));
    } else {
        /* First the piece of the body that came together with the headers. */
        if ((long) body_bytes > part_length) {
            body_bytes = (size_t) part_length;
        }
        fwrite(buffer + body_offset, 1, body_bytes, fptr);
        written_total = (long) body_bytes;

        /* Then the rest, until the whole range has arrived. */
        while (written_total < part_length) {
            long wanted = part_length - written_total;
            if (wanted > READ_CHUNK_SIZE) {
                wanted = READ_CHUNK_SIZE;
            }
            int received = SSL_read(conn, buffer, (int) wanted);
            if (received <= 0) {
                break;
            }
            fwrite(buffer, 1, (size_t) received, fptr);
            written_total += received;
        }

        if (written_total == part_length) {
            args->failed = 0;
            printf("part %d: bytes %ld-%ld received (%ld bytes)\n", args->part, args->first_byte, args->last_byte, part_length);
        } else {
            fprintf(stderr, "part %d: connection closed after %ld of %ld bytes\n", args->part, written_total, part_length);
        }
    }

    if (fptr != NULL) {
        fclose(fptr);
    }
    close_tls_connection(conn, socket_number);
    free(buffer);
    return NULL;
}

/* Joins the temporary part files into the output file, in order, and removes them. */
static int stitch_back_the_file(const char *filename, int no_of_parts)
{
    char file_name[512];
    char bytes[READ_CHUNK_SIZE];
    int result = 0;

    FILE *fptr = fopen(filename, "wb");
    if (fptr == NULL) {
        perror(filename);
        return -1;
    }

    for (int i = 0; i < no_of_parts; i++) {
        part_file_name(file_name, sizeof(file_name), filename, i);
        FILE *intermediate_file = fopen(file_name, "rb");
        if (intermediate_file == NULL) {
            perror(file_name);
            result = -1;
            continue;
        }

        size_t size;
        while ((size = fread(bytes, 1, sizeof(bytes), intermediate_file)) > 0) {
            fwrite(bytes, 1, size, fptr);
        }
        fclose(intermediate_file);
        remove(file_name);
    }

    fclose(fptr);
    return result;
}

static void remove_part_files(const char *filename, int no_of_parts)
{
    char file_name[512];
    for (int i = 0; i < no_of_parts; i++) {
        part_file_name(file_name, sizeof(file_name), filename, i);
        remove(file_name);
    }
}

int main(int argc, char **argv)
{
    char *https_link = NULL;
    char *destination_file_name = NULL;
    char *no_of_tcp_connections = NULL;

    char hst_name[256];
    char path[2048];
    char ip_address_destination[NI_MAXHOST];

    for (int i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], "-u") == 0) {
            https_link = argv[i + 1];
        }
        if (strcmp(argv[i], "-o") == 0) {
            destination_file_name = argv[i + 1];
        }
        if (strcmp(argv[i], "-n") == 0) {
            no_of_tcp_connections = argv[i + 1];
        }
    }

    if (https_link == NULL || destination_file_name == NULL || no_of_tcp_connections == NULL) {
        fprintf(stderr, "Usage: %s -u HTTPS_URL -o OUTPUT_FILE -n NUM_CONNECTIONS\n", argv[0]);
        return 1;
    }

    /* Split https://host/path into the host name and the path. */
    strcpy(path, "/");
    if (strncmp(https_link, "https://", 8) != 0 || sscanf(https_link + 8, "%255[^/]%2047s", hst_name, path) < 1) {
        fprintf(stderr, "The URL must look like https://host/path\n");
        return 1;
    }

    int no_of_tcp_connections_int = atoi(no_of_tcp_connections);
    if (no_of_tcp_connections_int < 1 || no_of_tcp_connections_int > MAX_CONNECTIONS) {
        fprintf(stderr, "The number of connections must be between 1 and %d\n", MAX_CONNECTIONS);
        return 1;
    }

    if (get_ip_from_request(hst_name, ip_address_destination, sizeof(ip_address_destination)) != 0) {
        return 1;
    }
    printf("Host %s resolved to %s\n", hst_name, ip_address_destination);

    /* One TLS context for the whole program; every connection gets its own session from it. */
    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (ssl_ctx == NULL) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    /* Verify the server's certificate against the system's trusted authorities. */
    SSL_CTX_set_default_verify_paths(ssl_ctx);
    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);

    /* Step 1: a HEAD request, to learn the size of the file without downloading it. */
    int socket_number = -1;
    SSL *conn = open_tls_connection(hst_name, ip_address_destination, ssl_ctx, &socket_number);
    if (conn == NULL) {
        SSL_CTX_free(ssl_ctx);
        return 1;
    }

    char request[4096];
    snprintf(request, sizeof(request),
             "HEAD %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: http_downloader/1.0\r\nConnection: close\r\n\r\n",
             path, hst_name);

    char response_buffer[MAX_HEADER_SIZE];
    size_t body_offset = 0;
    size_t body_bytes = 0;
    int accept_ranges = 0;
    long content_length = -1;
    int status = -1;

    if (send_request(conn, request) == 0
        && read_http_headers(conn, response_buffer, sizeof(response_buffer), &body_offset, &body_bytes) == 0) {
        status = http_status_code(response_buffer);
        content_length = process_http_response(response_buffer, &accept_ranges);
    }
    close_tls_connection(conn, socket_number);

    if (status != 200) {
        fprintf(stderr, "The server answered the HEAD request with status %d\n", status);
        SSL_CTX_free(ssl_ctx);
        return 1;
    }
    if (content_length <= 0) {
        fprintf(stderr, "The server did not send a Content-Length, so the file cannot be split into parts\n");
        SSL_CTX_free(ssl_ctx);
        return 1;
    }
    if (!accept_ranges) {
        printf("Note: the server does not announce Accept-Ranges: bytes. Trying range requests anyway.\n");
    }
    if ((long) no_of_tcp_connections_int > content_length) {
        no_of_tcp_connections_int = (int) content_length;
    }
    printf("File size: %ld bytes, downloading in %d parts\n", content_length, no_of_tcp_connections_int);

    /*
     * Step 2: split the file into equal parts. The last part also takes the bytes
     * that are left over when the size is not divisible by the number of parts.
     */
    long part_length = content_length / no_of_tcp_connections_int;

    pthread_t threads[MAX_CONNECTIONS];
    struct Arguments_for_thread_function arguments[MAX_CONNECTIONS];
    int started[MAX_CONNECTIONS];

    /* Step 3: start one thread per part. Every thread gets its own arguments. */
    for (int i = 0; i < no_of_tcp_connections_int; i++) {
        arguments[i].hst_name = hst_name;
        arguments[i].ip_address_destination = ip_address_destination;
        arguments[i].path = path;
        arguments[i].destination_file_name = destination_file_name;
        arguments[i].ssl_ctx = ssl_ctx;
        arguments[i].part = i;
        arguments[i].first_byte = i * part_length;
        arguments[i].last_byte = (i == no_of_tcp_connections_int - 1) ? content_length - 1 : (i + 1) * part_length - 1;
        arguments[i].failed = 1;

        started[i] = (pthread_create(&threads[i], NULL, parallel_function, (void *) &arguments[i]) == 0);
        if (!started[i]) {
            fprintf(stderr, "part %d: could not start a thread\n", i);
        }
    }

    /* Step 4: only now wait for the threads, so that all parts download at the same time. */
    int failed_parts = 0;
    for (int i = 0; i < no_of_tcp_connections_int; i++) {
        if (started[i]) {
            pthread_join(threads[i], NULL);
        }
        failed_parts += arguments[i].failed;
    }

    SSL_CTX_free(ssl_ctx);

    if (failed_parts > 0) {
        fprintf(stderr, "%d part(s) failed, no output file written\n", failed_parts);
        remove_part_files(destination_file_name, no_of_tcp_connections_int);
        return 1;
    }

    /* Step 5: join the parts in order. */
    if (stitch_back_the_file(destination_file_name, no_of_tcp_connections_int) != 0) {
        return 1;
    }
    printf("Saved %ld bytes to %s\n", content_length, destination_file_name);
    return 0;
}
