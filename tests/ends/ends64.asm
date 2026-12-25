.const
handler dq 0

.code

stop_it PROC
    jmp     qword ptr [handler]
stop_it ENDP
    ALIGN 16

t_padded PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    test    ecx, ecx
    je      failed
    lea     eax, [rcx + 1]
    add     rsp, 40
    ret
failed:
    call    stop_it
    nop
t_padded ENDP
    ALIGN 16

after_padded PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    call    t_goes
    add     rsp, 40
    ret
after_padded ENDP
    ALIGN 16

t_exact PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    db      66h, 90h, 66h, 90h, 66h, 90h, 90h
    call    stop_it
t_exact ENDP

after_exact PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    call    after_padded
    add     rsp, 40
    ret
after_exact ENDP
    ALIGN 16

t_widest PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    call    stop_it
    nop
t_widest ENDP
    ALIGN 16

after_widest PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    call    after_exact
    add     rsp, 40
    ret
after_widest ENDP
    ALIGN 16

t_goes PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    call    stop_it
    nop
    nop
    add     rsp, 40
    ret
t_goes ENDP

END
