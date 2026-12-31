obj-$(CONFIG_FUSEVEIL) += fuseveil.o
fuseveil-y := main.o

all:
	make -C $(KDIR) M=$(PWD) modules

clean:
	make -C $(KDIR) M=$(PWD) clean
