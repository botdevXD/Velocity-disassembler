_TEXT SEGMENT

odd_core PROC
again:
    paddd   xmm5, xmm4
    pxor    xmm8, xmm5
    pshufd  xmm8, xmm8, 39h
    paddd   xmm4, xmm8
    lea     r11, [r11 + r11 * 2 + 7]
    dec     eax
    jnz     again
    movdqa  xmm2, xmm5
    mov     r10, r11
    ret
odd_core ENDP

t_odd PROC FRAME
    sub     rsp, 38h
    .allocstack 38h
    movaps  [rsp + 20h], xmm8
    .savexmm128 xmm8, 20h
    .endprolog
    movdqu  xmm5, [rcx]
    movdqu  xmm4, [rcx + 10h]
    movdqu  xmm8, [rcx + 20h]
    movsxd  r11, edx
    mov     eax, edx
    and     eax, 7
    inc     eax
    call    odd_core
    movdqu  [rcx], xmm2
    movdqu  [rcx + 30h], xmm8
    mov     [rcx + 40h], r10
    mov     eax, r10d
    movaps  xmm8, [rsp + 20h]
    add     rsp, 38h
    ret
t_odd ENDP

_TEXT ENDS
END
