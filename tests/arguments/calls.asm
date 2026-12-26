.686
.xmm
.model flat

.const
text    db "a text that is passed on", 0
format  db "%s and %s and %d", 0
yes     db "yes", 0
no      db "no", 0

.code
copy_it PROC
    mov     eax, [esp + 4]
    mov     ecx, [esp + 8]
    mov     edx, [esp + 12]
    mov     cl, [ecx]
    mov     [eax], cl
    mov     [eax + 1], dl
    ret
copy_it ENDP

fail_it PROC
    mov     ecx, 5
    int     29h
fail_it ENDP

make_it PROC
    mov     edx, [esp + 4]
    mov     [ecx], edx
    mov     [ecx + 4], edx
    mov     eax, ecx
    ret     4
make_it ENDP

take_it PROC
    mov     eax, [esp + 4]
    add     eax, [esp + 8]
    ret
take_it ENDP

print_it PROC
    push    ebp
    mov     ebp, esp
    lea     eax, [ebp + 12]
    push    eax
    push    dword ptr [ebp + 8]
    call    take_it
    add     esp, 8
    pop     ebp
    ret
print_it ENDP

both_it PROC
    movups  xmm0, [esp + 4]
    movups  xmm1, [esp + 20]
    paddd   xmm0, xmm1
    movd    eax, xmm0
    ret
both_it ENDP

t_wide PROC
    push    ebp
    mov     ebp, esp
    push    esi
    sub     esp, 0D4h
    lea     esi, [ebp - 0D0h]
    push    24
    push    offset text
    push    esi
    call    copy_it
    add     esp, 0Ch
    mov     eax, [ebp + 8]
    cmp     eax, 20h
    jae     bad
    add     esp, 0D4h
    pop     esi
    pop     ebp
    ret
bad:
    sub     esp, 14h
    xorps   xmm0, xmm0
    movups  [esp], xmm0
    mov     dword ptr [esp + 10h], 0
    call    fail_it
t_wide ENDP

t_choice PROC
    push    ebp
    mov     ebp, esp
    mov     ecx, offset yes
    mov     edx, offset no
    cmp     dword ptr [ebp + 8], 0
    push    dword ptr [ebp + 12]
    mov     eax, edx
    cmovne  eax, ecx
    push    eax
    cmp     dword ptr [ebp + 16], 0
    mov     eax, edx
    cmovne  eax, ecx
    push    eax
    push    offset format
    call    print_it
    add     esp, 10h
    pop     ebp
    ret
t_choice ENDP

t_built PROC
    push    ebp
    mov     ebp, esp
    sub     esp, 8
    mov     ecx, esp
    push    dword ptr [ebp + 8]
    call    make_it
    call    take_it
    add     esp, 8
    pop     ebp
    ret
t_built ENDP

t_pair PROC
    push    ebp
    mov     ebp, esp
    mov     ecx, [ebp + 8]
    movups  xmm0, [ecx]
    movups  xmm1, [ecx + 16]
    sub     esp, 10h
    mov     eax, esp
    sub     esp, 10h
    movups  [eax], xmm1
    mov     eax, esp
    movups  [eax], xmm0
    call    both_it
    add     esp, 20h
    pop     ebp
    ret
t_pair ENDP

t_kept PROC
    push    ebp
    mov     ebp, esp
    push    esi
    sub     esp, 10h
    mov     [ebp - 8], esp
    lea     esi, [ebp - 14h]
    mov     eax, [ebp + 8]
    and     eax, 0FFh
    sub     esp, eax
    mov     esp, [ebp - 8]
    push    7
    push    offset text
    push    esi
    call    copy_it
    add     esp, 0Ch
    movzx   eax, byte ptr [ebp - 14h]
    add     esp, 10h
    pop     esi
    pop     ebp
    ret
t_kept ENDP

t_minus PROC
    mov     eax, [esp + 4]
    cmp     eax, [esp + 8]
    jle     small_enough
    or      eax, -1
    or      edx, eax
    ret
small_enough:
    cdq
    ret
t_minus ENDP

t_passes PROC
    push    3
    push    dword ptr [esp + 8]
    call    t_minus
    add     esp, 8
    add     eax, 1
    adc     edx, 0
    ret
t_passes ENDP

END
