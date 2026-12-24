.686
.model flat

PUBLIC inside_it, filter_it, handle_it

fill MACRO more
    db ((32 - (($ - origin + more) AND 15)) AND 15) dup (0CCh)
ENDM

CONST SEGMENT
cookie  dd 0BB40E64Eh
scopes  dd -2, 0, 0, 0, -2, filter_it, handle_it
CONST ENDS

.code
ASSUME fs:NOTHING
origin LABEL BYTE

check_it PROC
    cmp     ecx, cookie
    jne     bad
    ret
bad:
    jmp     report_it
check_it ENDP
    fill 0

report_it PROC
    push    ebp
    mov     ebp, esp
    mov     ecx, 2
    int     29h
report_it ENDP
    fill 0

t_guarded PROC
    push    ebp
    mov     ebp, esp
    push    ecx
    mov     eax, cookie
    xor     eax, ebp
    mov     [ebp - 4], eax
    mov     eax, [ebp + 8]
    imul    eax, eax
    mov     ecx, [ebp - 4]
    xor     ecx, ebp
    cmp     cookie, ecx
    jne     failed
    mov     esp, ebp
    pop     ebp
    ret
    fill 10
failed:
    mov     ecx, [ebp - 4]
    xor     ecx, ebp
    call    check_it
t_guarded ENDP

next_plain PROC
    mov     eax, [ecx + 12]
    add     eax, 5
    ret
next_plain ENDP
    fill 0

t_uses PROC
    mov     ecx, [esp + 4]
    call    next_plain
    ret
t_uses ENDP
    fill 0

tail_plain PROC
    push    esi
    mov     esi, [esp + 8]
    lea     eax, [esi + esi * 2]
    pop     esi
    ret
tail_plain ENDP
    fill 0

tail_framed PROC
    push    ebp
    mov     ebp, esp
    mov     eax, [ebp + 8]
    neg     eax
    pop     ebp
    ret
tail_framed ENDP
    fill 0

t_tail PROC
    push    ebp
    mov     ebp, esp
    cmp     dword ptr [ebp + 8], 7
    pop     ebp
    je      tail_framed
    jmp     tail_plain
t_tail ENDP
    fill 0

behind_it PROC
    mov     eax, [esp + 4]
    not     eax
    ret
behind_it ENDP
    fill 0

t_thunk PROC
    db      0E9h
    dd      behind_it - $ - 4
t_thunk ENDP
    fill 0

t_copy PROC
    push    esi
    push    edi
    mov     esi, [esp + 16]
    mov     edi, [esp + 12]
    mov     ecx, [esp + 20]
    test    edi, 3
    jz      inside_it
    rep     movsb
    jmp     inside_it
    fill 0
inside_it::
    shr     ecx, 2
    rep     movsd
    mov     eax, [esp + 12]
    pop     edi
    pop     esi
    ret
t_copy ENDP
    fill 0

prolog_it PROC
    push    offset prolog_it
    push    dword ptr fs:[0]
    mov     eax, [esp + 16]
    mov     [esp + 16], ebp
    lea     ebp, [esp + 16]
    sub     esp, eax
    push    ebx
    push    esi
    push    edi
    mov     [ebp - 18h], esp
    push    dword ptr [ebp - 8]
    lea     eax, [ebp - 10h]
    mov     fs:[0], eax
    ret
prolog_it ENDP
    fill 0

stop_it PROC
    push    8
    push    offset scopes
    call    prolog_it
    and     dword ptr [ebp - 4], 0
    call    behind_it
    jmp     over
filter_it::
    xor     eax, eax
    inc     eax
    ret
handle_it::
    mov     esp, [ebp - 18h]
over:
    mov     dword ptr [ebp - 4], 0FFFFFFFEh
    call    report_it
    db      0CCh
stop_it ENDP

after_it PROC
    push    ebp
    mov     ebp, esp
    mov     eax, 9
    pop     ebp
    ret
after_it ENDP
    fill 0

t_stops PROC
    cmp     dword ptr [esp + 4], 0
    je      fine
    call    stop_it
fine:
    call    after_it
    ret
t_stops ENDP

END
