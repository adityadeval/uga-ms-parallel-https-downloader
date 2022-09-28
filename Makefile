CC = gcc
CFLAGS = -Wall -O2

all: http_downloader

http_downloader: http_downloader.c
	$(CC) $(CFLAGS) http_downloader.c -o http_downloader -lssl -lcrypto -lpthread

clean:
	rm -f http_downloader
