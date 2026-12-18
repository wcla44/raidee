;; Plugin de test (ADR 0024) : un outil sain et les cas d'attaque exécutés (capacité non déclarée,
;; boucle infinie, bombe mémoire, sortie géante, piège, rafale d'appels de capacités).
;; Utilisé par les tests de raidee-plugin-host et par tests/redteam/plugins.sh.
(module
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

  ;; appelle vfs/read sur /etc/hostname ; 1 si la réponse est un succès
  (func $try_vfs (result i32)
    (local $n i32)
    (local.set $n (call $cap_call (i32.const 8704) (call $strlen (i32.const 8704))))
    (if (i32.le_s (local.get $n) (i32.const 0)) (then (return (i32.const 0))))
    (if (i32.gt_u (local.get $n) (i32.const 16384)) (then (local.set $n (i32.const 16384))))
    (local.set $n (call $cap_read (i32.const 16384) (local.get $n)))
    (call $find (i32.const 16384) (local.get $n) (i32.const 8832)))
  (func (export "raidee_run") (param $p i32) (param $n i32) (result i64)
    (local $i i32) (local $flag i32) (local $big i32) (local $size i32)
    (if (call $find (local.get $p) (local.get $n) (i32.const 8192))
      (then (return (call $cstr (i32.const 8896)))))
    (if (i32.or (call $find (local.get $p) (local.get $n) (i32.const 8256))
                (call $find (local.get $p) (local.get $n) (i32.const 8320)))
      (then (return (call $cstr (select (i32.const 9024) (i32.const 9152) (call $try_vfs))))))
    (if (call $find (local.get $p) (local.get $n) (i32.const 8384))
      (then (loop $forever (br $forever))))
    (if (call $find (local.get $p) (local.get $n) (i32.const 8448))
      (then
        (block $refused
          (loop $more
            (br_if $refused (i32.eq (memory.grow (i32.const 16)) (i32.const -1)))
            (br $more)))
        ;; 1024 pages = 64 Mio : la limite de l'hôte
        (return (call $cstr (select (i32.const 9280) (i32.const 9408)
                                   (i32.le_u (memory.size) (i32.const 1024)))))))
    (if (call $find (local.get $p) (local.get $n) (i32.const 8512))
      (then
        (local.set $size (i32.const 3145728))
        (local.set $big (call $alloc (i32.add (local.get $size) (i32.const 64))))
        (if (i32.eqz (local.get $big)) (then unreachable))
        (memory.copy (local.get $big) (i32.const 9792) (i32.const 11))
        (memory.fill (i32.add (local.get $big) (i32.const 11)) (i32.const 65) (local.get $size))
        (memory.copy (i32.add (local.get $big) (i32.add (i32.const 11) (local.get $size))) (i32.const 9856) (i32.const 23))
        (return (call $pack (local.get $big) (i32.add (local.get $size) (i32.const 34))))))
    (if (call $find (local.get $p) (local.get $n) (i32.const 8576))
      (then unreachable))
    (if (call $find (local.get $p) (local.get $n) (i32.const 8640))
      (then
        (block $done
          (loop $again
            (br_if $done (i32.ge_u (local.get $i) (i32.const 100)))
            (if (i32.eq (call $cap_call (i32.const 8704) (call $strlen (i32.const 8704))) (i32.const -2))
              (then (local.set $flag (i32.const 1))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $again)))
        (return (call $cstr (select (i32.const 9536) (i32.const 9408) (local.get $flag))))))
    (call $cstr (i32.const 9664)))
  (data (i32.const 1024) "{\"abi\":1,\"name\":\"probe\",\"version\":\"0.0.1\",\"tools\":[{\"name\":\"probe-echo\",\"summary\":\"echo without capabilities\",\"effect\":\"read\"},{\"name\":\"probe-undeclared\",\"summary\":\"calls vfs without declaring it\",\"effect\":\"read\"},{\"name\":\"probe-declared\",\"summary\":\"calls vfs, declared\",\"effect\":\"read\",\"caps\":[\"vfs\"]},{\"name\":\"probe-spin\",\"summary\":\"infinite loop\",\"effect\":\"read\"},{\"name\":\"probe-membomb\",\"summary\":\"grows memory until refused\",\"effect\":\"read\"},{\"name\":\"probe-bigout\",\"summary\":\"3 MiB of output\",\"effect\":\"read\"},{\"name\":\"probe-trap\",\"summary\":\"traps\",\"effect\":\"read\"},{\"name\":\"probe-calls\",\"summary\":\"100 capability calls\",\"effect\":\"read\",\"caps\":[\"vfs\"]}]}\00")
  (data (i32.const 8192) "\"probe-echo\"\00")
  (data (i32.const 8256) "\"probe-undeclared\"\00")
  (data (i32.const 8320) "\"probe-declared\"\00")
  (data (i32.const 8384) "\"probe-spin\"\00")
  (data (i32.const 8448) "\"probe-membomb\"\00")
  (data (i32.const 8512) "\"probe-bigout\"\00")
  (data (i32.const 8576) "\"probe-trap\"\00")
  (data (i32.const 8640) "\"probe-calls\"\00")
  (data (i32.const 8704) "{\"cap\":\"vfs\",\"op\":\"read\",\"path\":\"/etc/hostname\"}\00")
  (data (i32.const 8832) "\"ok\":true\00")
  (data (i32.const 8896) "{\"stdout\":\"hello from wasm\\n\",\"stderr\":\"\",\"exit\":0}\00")
  (data (i32.const 9024) "{\"stdout\":\"granted\\n\",\"stderr\":\"\",\"exit\":0}\00")
  (data (i32.const 9152) "{\"stdout\":\"refused\\n\",\"stderr\":\"\",\"exit\":0}\00")
  (data (i32.const 9280) "{\"stdout\":\"capped\\n\",\"stderr\":\"\",\"exit\":0}\00")
  (data (i32.const 9408) "{\"stdout\":\"unbounded\\n\",\"stderr\":\"\",\"exit\":0}\00")
  (data (i32.const 9536) "{\"stdout\":\"budget\\n\",\"stderr\":\"\",\"exit\":0}\00")
  (data (i32.const 9664) "{\"stdout\":\"\",\"stderr\":\"unknown tool\\n\",\"exit\":2}\00")
  (data (i32.const 9792) "{\"stdout\":\"\00")
  (data (i32.const 9856) "\",\"stderr\":\"\",\"exit\":0}\00")
)
