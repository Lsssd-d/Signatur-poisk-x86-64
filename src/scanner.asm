; scanner.asm - сигнатурный сканер, NASM, x86-64 Linux
default rel                     ; адресация относительно RIP

global find_sig, scan_file, scan_dir    ; видны из C
extern report_result                    ; определена в main.c

; Номера системных вызовов Linux x86-64
SYS_READ        equ 0
SYS_OPEN        equ 2
SYS_CLOSE       equ 3
SYS_GETDENTS64  equ 217
SYS_FSTAT       equ 5
MAX_FILE_SIZE   equ 1048576     ; лимит 1 МиБ
STAT_BUF_SIZE   equ 144         ; размер struct stat в x86-64 Linux
ST_SIZE_OFFSET  equ 48          ; смещение поля st_size в struct stat


; Флаги open
O_RDONLY        equ 0
O_DIRECTORY     equ 0x10000

; Поля структуры linux_dirent64
D_RECLEN        equ 16
D_TYPE          equ 18
D_NAME          equ 19
DT_REG          equ 8           ; обычный файл

; Размеры буферов
BUF_SIZE        equ 4*1024*1024 ; 4 МиБ на содержимое файла
DIR_BUF_SIZE    equ 32768
PATH_BUF_SIZE   equ 4096

section .bss
    alignb 16
file_buf:   resb BUF_SIZE       ; содержимое проверяемого файла
dir_buf:    resb DIR_BUF_SIZE   ; записи каталога
path_buf:   resb PATH_BUF_SIZE  ; полный путь каталог/имя
prefix_len: resq 1              ; длина части каталог/
stat_buf:   resb STAT_BUF_SIZE


section .text
; rdi = buf, rsi = len, rdx = sig, rcx = siglen
; возврат: rax = смещение первого вхождения или -1
find_sig:
    test rcx, rcx               ; пустая сигнатура - нечего искать
    jz   .not_found
    cmp  rsi, rcx               ; файл короче сигнатуры
    jb   .not_found

    mov  r8, rsi
    sub  r8, rcx                ; r8 = последняя допустимая позиция n-m
    xor  r9, r9                 ; r9 = i = 0

.outer:                         ; цикл по начальным позициям
    cmp  r9, r8
    ja   .not_found             ; i > n-m - все позиции проверены
    lea  r11, [rdi + r9]        ; r11 = &buf[i]
    xor  r10, r10               ; r10 = j = 0

.inner:                         ; цикл сравнения байтов
    mov  al, [r11 + r10]        ; al = buf[i+j]
    cmp  al, [rdx + r10]        ; сравниваем с sig[j]
    jne  .next                  ; не совпало - следующая позиция
    inc  r10
    cmp  r10, rcx
    jb   .inner                 ; j < m - продолжаем сравнение
    mov  rax, r9                ; совпали все m байтов
    ret

.next:
    inc  r9
    jmp  .outer

.not_found:
    mov  rax, -1
    ret
; rdi = path, rsi = sig, rdx = siglen
; возврат: смещение, -1 (не найдено), -2 (ошибка) или -3 (превышен размер)
scan_file:
    push rbx                    ; сохраняемые регистры, которые используем
    push r12
    push r13
    push r14
    sub  rsp, 8                 ; выравнивание стека на 16

    mov  r12, rsi               ; r12 = sig
    mov  r13, rdx               ; r13 = siglen

    ; fd = open(path, O_RDONLY)
    mov  eax, SYS_OPEN
    mov  esi, O_RDONLY
    xor  edx, edx
    syscall
    test rax, rax
    js   .error                 ; отрицательный результат - ошибка
    mov  rbx, rax               ; rbx = fd

    ; fstat(fd, &stat_buf) — узнаём размер файла
    mov  eax, SYS_FSTAT
    mov  rdi, rbx
    lea  rsi, [stat_buf]
    syscall
    test rax, rax
    js   .error_close

    ; Сравниваем st_size с MAX_FILE_SIZE
    mov  rax, [stat_buf + ST_SIZE_OFFSET]
    cmp  rax, MAX_FILE_SIZE
    ja   .too_large             ; если больше лимита — пропускаем файл

    xor  r14, r14               ; r14 = прочитано байтов

.read_loop:
    mov  rdx, BUF_SIZE
    sub  rdx, r14               ; rdx = свободное место в буфере
    jz   .read_done             ; буфер заполнен
    xor  eax, eax               ; SYS_READ = 0
    mov  rdi, rbx
    lea  rsi, [file_buf]
    add  rsi, r14               ; дописываем в конец прочитанного
    syscall
    test rax, rax
    js   .error_close
    jz   .read_done             ; 0 - конец файла
    add  r14, rax
    jmp  .read_loop

.read_done:
    mov  eax, SYS_CLOSE
    mov  rdi, rbx
    syscall

    lea  rdi, [file_buf]        ; find_sig(file_buf, r14, sig, siglen)
    mov  rsi, r14
    mov  rdx, r12
    mov  rcx, r13
    call find_sig
    jmp  .exit

.too_large:
    mov  eax, SYS_CLOSE
    mov  rdi, rbx
    syscall
    mov  rax, -3
    jmp  .exit

.error_close:
    mov  eax, SYS_CLOSE
    mov  rdi, rbx
    syscall
.error:
    mov  rax, -2

.exit:
    add  rsp, 8
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

; rdi = dirpath, rsi = sig, rdx = siglen
; возврат: число заражённых файлов или -1 при ошибке
scan_dir:
    push rbx                    ; rbx = fd каталога
    push rbp                    ; rbp = сколько байтов вернул getdents64
    push r12                    ; r12 = sig
    push r13                    ; r13 = siglen
    push r14                    ; r14 = позиция в dir_buf
    push r15                    ; r15 = счётчик заражённых
    sub  rsp, 8                 ; выравнивание + ячейка [rsp] для результата

    mov  r12, rsi
    mov  r13, rdx
    xor  r15, r15

    ; 1. Копируем путь каталога в path_buf
    lea  r8, [path_buf]
    xor  ecx, ecx
.copy_dir:
    mov  al, [rdi + rcx]
    mov  [r8 + rcx], al
    test al, al
    jz   .copy_dir_done
    inc  rcx
    cmp  rcx, PATH_BUF_SIZE - 256   ; оставляем место под имя файла
    jb   .copy_dir
    jmp  .fail                  ; путь слишком длинный
.copy_dir_done:
    test rcx, rcx
    jz   .add_slash
    cmp  byte [r8 + rcx - 1], '/'   ; уже заканчивается на '/'?
    je   .slash_ok
.add_slash:
    mov  byte [r8 + rcx], '/'
    inc  rcx
.slash_ok:
    mov  [prefix_len], rcx

    ; 2. Открываем каталог (rdi по-прежнему указывает на путь)
    mov  eax, SYS_OPEN
    mov  esi, O_RDONLY | O_DIRECTORY
    xor  edx, edx
    syscall
    test rax, rax
    js   .fail
    mov  rbx, rax

    ; 3. Читаем порцию записей каталога
.read_dir:
    mov  eax, SYS_GETDENTS64
    mov  rdi, rbx
    lea  rsi, [dir_buf]
    mov  edx, DIR_BUF_SIZE
    syscall
    test rax, rax
    js   .fail_close
    jz   .done                  ; 0 - записи закончились
    mov  rbp, rax
    xor  r14, r14

    ; 4. Перебираем записи в буфере
.next_entry:
    cmp  r14, rbp
    jae  .read_dir              ; порция обработана - читаем следующую
    lea  r8, [dir_buf]
    add  r8, r14                ; r8 = адрес текущей записи
    cmp  byte [r8 + D_TYPE], DT_REG
    jne  .advance               ; не обычный файл - пропускаем

    ; 5. Дописываем имя файла после каталог"/"
    lea  rsi, [r8 + D_NAME]
    lea  rdi, [path_buf]
    add  rdi, [prefix_len]
.copy_name:
    mov  al, [rsi]
    mov  [rdi], al
    inc  rsi
    inc  rdi
    test al, al
    jnz  .copy_name

    ; 6. Проверяем файл
    lea  rdi, [path_buf]
    mov  rsi, r12
    mov  rdx, r13
    call scan_file
    mov  [rsp], rax             ; сохраняем результат
    test rax, rax
    js   .report
    inc  r15                    ; найдено - увеличиваем счётчик
.report:
    lea  rdi, [path_buf]
    mov  rsi, [rsp]
    call report_result wrt ..plt

    ; 7. Переходим к следующей записи
.advance:
    lea  r8, [dir_buf]
    movzx eax, word [r8 + r14 + D_RECLEN]
    add  r14, rax
    jmp  .next_entry

.done:
    mov  eax, SYS_CLOSE
    mov  rdi, rbx
    syscall
    mov  rax, r15
    jmp  .exit
.fail_close:
    mov  eax, SYS_CLOSE
    mov  rdi, rbx
    syscall
.fail:
    mov  rax, -1
.exit:
    add  rsp, 8
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbp
    pop  rbx
    ret

section .note.GNU-stack noalloc noexec nowrite progbits
