.code16
.global _start
_start:
  cli
  xorw %ax,%ax
  movw %ax,%ds
  movw %ax,%ss
  movw $0x7c00,%sp
  movw $0x3fb,%dx
  movb $0x80,%al
  outb %al,%dx
  movw $0x3f8,%dx
  movb $1,%al
  outb %al,%dx
  incw %dx
  xorb %al,%al
  outb %al,%dx
  movw $0x3fb,%dx
  movb $3,%al
  outb %al,%dx
  movw $message,%si
next:
  lodsb
  testb %al,%al
  jz done
  movb %al,%bl
wait_tx:
  movw $0x3fd,%dx
  inb %dx,%al
  testb $0x20,%al
  jz wait_tx
  movw $0x3f8,%dx
  movb %bl,%al
  outb %al,%dx
  jmp next
done:
  movw $0xf4,%dx
  movl $0x10,%eax
  outl %eax,%dx
  hlt
  jmp done
message:
  .asciz "LLMD_KVM_GUEST_EXEC_PASS\r\n"
.org 510
.word 0xaa55
