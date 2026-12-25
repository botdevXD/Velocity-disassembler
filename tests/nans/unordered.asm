.code
t_unordered PROC
    xor eax, eax
    ucomisd xmm0, xmm1
    setp al
    ret
t_unordered ENDP
t_ordered PROC
    ucomisd xmm0, xmm1
    jnp both
    mov eax, 7
    ret
both:
    mov eax, 4
    ret
t_ordered ENDP
END
