CC := gcc
CFLAGS := -Wall -ggdb -O0 -lcap


jailcel:  util.o jailcel.o
	$(CC) $(CFLAGS) -o jailcel util.o jailcel.o

util.o: util.c
	$(CC) $(CFLAGS) -o util.o -c util.c

jailcel.o: jailcel.c
	$(CC) $(CFLAGS) -o jailcel.o -c jailcel.c

tests.o: tests.c
	$(CC) $(CFLAGS) -o tests.o -c tests.c
tests: tests.o util.o
	$(CC) $(CFLAGS) -o tests tests.o util.o

clean:
	rm -f *.o jailcel tests
.PHONY: clean
