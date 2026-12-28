# Attacker firmware (Raspberry Pi Pico)

Not written yet. The Pico firmware that sits inline on bus B goes in this folder.

It must answer the controller at 0x30 and talk to the node at 0x30 on its other bus (see section 2 of the main README). Use it only on our own test bench.

It must not contain the HMAC key: in our threat model the attacker does not know it.
