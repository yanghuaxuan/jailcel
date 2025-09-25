CC := gcc
#CFLAGS := -Wall -std=c23 -ggdb -O0 -lcap
CFLAGS := -Wall -std=c23 -fsanitize=address -ggdb -O0 -lcap

objects = jailcel.o util.o unveil.o xsnprintf.o

jailcel: $(objects)
	$(CC) $(CFLAGS) -o $@ $^

util.o: util.c
	$(CC) $(CFLAGS) -o $@ -c $^
jailcel.o: jailcel.c
	$(CC) $(CFLAGS) -o $@ -c $^
unveil.o: unveil.c
	$(CC) $(CFLAGS) -o $@ -c $^
xsnprintf.o: xsnprintf.c
	$(CC) $(CFLAGS) -o $@ -c $^

tests.o: tests.c
	$(CC) $(CFLAGS) -o tests.o -c tests.c
tests: tests.o util.o
	$(CC) $(CFLAGS) -o tests tests.o util.o

clean:
	rm -f *.o jailcel tests
.PHONY: clean
