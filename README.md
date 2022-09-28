# Parallel HTTPS Downloader in C

***Parallel HTTPS Downloader*** is a command-line program in C that downloads one file over HTTPS in several byte ranges at the same time. Each range gets its own thread, TCP connection and TLS session, and the parts are joined into the output file. No HTTP library is used: the program opens the sockets, runs TLS through OpenSSL, and builds and parses the HTTP messages itself.

- **Course:** CSCI 6760 Computer Networks, University of Georgia (UGA), Fall 2022 (Project 2), part of my M.S. in Computer Science
- **Stack:** C, POSIX sockets, pthreads, OpenSSL
- **Team:** two people

## How it works

```mermaid
sequenceDiagram
    participant M as main thread
    participant S as HTTPS server
    participant T as part threads (one per connection)
    M->>S: DNS lookup, TCP connect, TLS handshake
    M->>S: HEAD /file
    S-->>M: 200 OK, Content-Length: N
    Note over M: split N bytes into equal ranges
    M->>T: start one thread per range
    par every thread, at the same time
        T->>S: own TCP + TLS, GET /file with Range: bytes=a-b
        S-->>T: 206 Partial Content, bytes a to b
        Note over T: write the bytes to a part file
    end
    T-->>M: all threads joined
    Note over M: join the part files in order, delete them
```

1. The host name is resolved with `getaddrinfo`, and a TCP connection to port 443 is opened.
2. OpenSSL performs the TLS handshake on that socket. The program sends the host name (SNI) and verifies the server's certificate against the system's trusted authorities.
3. A `HEAD` request returns the headers only. `Content-Length` gives the size of the file.
4. The size is divided by the number of connections. The last part also takes the bytes left over by the division.
5. One thread per part opens its own connection and asks for its bytes with a `Range` header. The server must answer `206 Partial Content`.
6. The response arrives in pieces of any size. Each thread finds the blank line that ends the headers, then reads exactly as many body bytes as its range holds, and writes them to its own part file.
7. When every thread has finished, the part files are joined in order into the output file and removed. If any part failed, no output file is written.

## Build and run

Needs Linux, `gcc`, `make` and the OpenSSL development files (`libssl-dev` on Debian and Ubuntu).

```bash
make
./http_downloader -u https://cdn.kernel.org/pub/linux/kernel/v2.0/linux-2.0.tar.gz -o linux-2.0.tar.gz -n 8
```

| Option | Meaning |
|---|---|
| `-u HTTPS_URL` | The file to download. Must start with `https://`. |
| `-o OUTPUT_FILE` | Where to save it. |
| `-n NUM_CONNECTIONS` | Number of parallel connections, 1 to 64. |

## Example run

```
$ ./http_downloader -u https://cdn.kernel.org/pub/linux/kernel/v2.0/linux-2.0.tar.gz -o linux-2.0.tar.gz -n 8
Host cdn.kernel.org resolved to 151.101.65.176
File size: 5843677 bytes, downloading in 8 parts
part 3: bytes 2191377-2921835 received (730459 bytes)
part 4: bytes 2921836-3652294 received (730459 bytes)
part 1: bytes 730459-1460917 received (730459 bytes)
part 7: bytes 5113213-5843676 received (730464 bytes)
part 5: bytes 3652295-4382753 received (730459 bytes)
part 6: bytes 4382754-5113212 received (730459 bytes)
part 0: bytes 0-730458 received (730459 bytes)
part 2: bytes 1460918-2191376 received (730459 bytes)
Saved 5843677 bytes to linux-2.0.tar.gz
```

The parts finish in a different order on every run, because they really travel at the same time. The last part is five bytes longer: it takes the remainder of the division.

Downloads of two files (1 MB and 5.8 MB) with 1, 4, 5 and 8 connections were compared with the same files fetched by `curl`: the SHA-256 checksums are identical. The 5.8 MB file with 1, 4 and 8 connections, and the `curl` copy:

```
$ sha256sum out-1.tar.gz out-4.tar.gz out-8.tar.gz curl-copy.tar.gz
55ab5ce738670c2cc7c0352b7fa1d822ee9712d944d22dc881d285c45176661d  out-1.tar.gz
55ab5ce738670c2cc7c0352b7fa1d822ee9712d944d22dc881d285c45176661d  out-4.tar.gz
55ab5ce738670c2cc7c0352b7fa1d822ee9712d944d22dc881d285c45176661d  out-8.tar.gz
55ab5ce738670c2cc7c0352b7fa1d822ee9712d944d22dc881d285c45176661d  curl-copy.tar.gz
```

Errors are reported before any part is downloaded:

```
$ ./http_downloader -u https://www.rfc-editor.org/rfc/does-not-exist.txt -o x.txt -n 4
Host www.rfc-editor.org resolved to 104.18.20.81
The server answered the HEAD request with status 404

$ ./http_downloader -u http://example.com/ -o x.txt -n 4
The URL must look like https://host/path
```

## Key takeaways

- HTTP is text over a byte stream: headers and body are not guaranteed to arrive in separate reads, so the client has to find the end of the headers and count the body bytes itself.
- What TLS adds on top of TCP in code: a context, one session per connection, the handshake, SNI and certificate verification.
- `HEAD` and `Range` requests, and why `206 Partial Content` is the only acceptable reply to a range request.
- Each thread needs its own argument struct, and joining a thread right after starting it turns a parallel program back into a sequential one.
- Each thread writes to its own part file, so nothing is shared during the download and no lock is needed.

## Limits

- The server must send `Content-Length` and support byte ranges. Servers that answer with chunked encoding only are refused with a clear message.
- IPv4 only. No redirects are followed, and a failed part is not retried.
- On a fast connection the gain over a single connection is small. Splitting pays off when the server or the network limits the speed of each connection.
