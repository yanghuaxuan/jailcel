CC := gcc
CFLAGS := -Wall


jailcel:  util.o jailcel.o
	$(CC) -o jailcel util.o jailcel.o

util.o: util.c
	$(CC) $(CFLAGS) -o util.o -c util.c

jailcel.o: jailcel.c
	$(CC) $(CFLAGS) -o jailcel.o -c jailcel.c

clean:
	rm -f *.o jailcel
.PHONY: clean
