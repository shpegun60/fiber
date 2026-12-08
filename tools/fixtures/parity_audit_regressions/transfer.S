.syntax unified
.thumb
.text
.global transfer_probe
.type transfer_probe, %function
.thumb_func
transfer_probe:
    AUDIT_TRANSFER
    bx lr
.size transfer_probe, .-transfer_probe
