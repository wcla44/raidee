;; Cas d'attaque (ADR 0024) : un module qui importe WASI (fd_write). Doit être refusé au chargement.
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "raidee:v1" "cap_call" (func $cap_call (param i32 i32) (result i32)))
  (import "raidee:v1" "cap_read" (func $cap_read (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  ;; tas : à partir de 32 Kio, croissance à la demande
  (global $heap (mut i32) (i32.const 32768))
  (func (export "raidee_abi_version") (result i32) (i32.const 1))
  (func $alloc (export "raidee_alloc") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.add (local.get $p) (local.get $n)))
    (block $ok
      (loop $grow
        (br_if $ok (i32.le_u (global.get $heap) (i32.mul (memory.size) (i32.const 65536))))
        (if (i32.eq (memory.grow (i32.const 1)) (i32.const -1)) (then (return (i32.const 0))))
        (br $grow)))
    (local.get $p))
  (func $strlen (param $p i32) (result i32)
    (local $n i32)
    (block $end
      (loop $l
        (br_if $end (i32.eqz (i32.load8_u (i32.add (local.get $p) (local.get $n)))))
        (local.set $n (i32.add (local.get $n) (i32.const 1)))
        (br $l)))
    (local.get $n))
  (func $pack (param $p i32) (param $n i32) (result i64)
    (i64.or (i64.shl (i64.extend_i32_u (local.get $p)) (i64.const 32)) (i64.extend_i32_u (local.get $n))))
  (func $cstr (param $p i32) (result i64) (call $pack (local.get $p) (call $strlen (local.get $p))))
  ;; 1 si la chaîne terminée par NUL $s apparaît dans [$h, $h+$hn)
  (func $find (param $h i32) (param $hn i32) (param $s i32) (result i32)
    (local $i i32) (local $j i32) (local $sn i32)
    (local.set $sn (call $strlen (local.get $s)))
    (block $no
      (loop $outer
        (br_if $no (i32.gt_u (i32.add (local.get $i) (local.get $sn)) (local.get $hn)))
        (local.set $j (i32.const 0))
        (block $mismatch
          (loop $inner
            (if (i32.ge_u (local.get $j) (local.get $sn)) (then (return (i32.const 1))))
            (br_if $mismatch
              (i32.ne (i32.load8_u (i32.add (local.get $h) (i32.add (local.get $i) (local.get $j))))
                      (i32.load8_u (i32.add (local.get $s) (local.get $j)))))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $inner)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $outer)))
    (i32.const 0))
  (func (export "raidee_plugin") (result i64) (call $cstr (i32.const 1024)))
  (func (export "raidee_run") (param i32 i32) (result i64) (call $cstr (i32.const 8192)))
  (data (i32.const 1024) "{\"abi\":1,\"name\":\"wasi\",\"version\":\"1\",\"tools\":[{\"name\":\"wasi-write\",\"summary\":\"writes with WASI\",\"effect\":\"read\"}]}\00")
  (data (i32.const 8192) "{\"stdout\":\"x\",\"stderr\":\"\",\"exit\":0}\00")
)
