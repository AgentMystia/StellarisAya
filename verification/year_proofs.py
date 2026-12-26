"""Local invariants for the simulation paths. See year.py for real instruction tests."""


def run(check, var, bv, join):
    if __package__:
        from . import marker_fifo,root_induction
    else:
        import marker_fifo,root_induction
    marker_fifo.run(check,var)
    root_induction.run(check,var)
    ordered_consumer(check,var)
    copy_contract(check, var, bv)
    search_progress(check, var, bv)
    mark_interleavings(check, var)
    marker_with_clears(check, var)
    # Signed saturation in PACKSSDW/PACKSSWB leaves 0 and -1 unchanged.
    # PMOVMSKB extracts one bit per byte, lowest-address byte first.
    for n in (8, 16):
        bits = 128 // n
        declarations = var('key', 32) + ''.join(var(f'v{i}', 32) for i in range(n))
        conditions = [f'(= key v{i})' for i in range(n)]
        lanes = [f'(ite {v} {bv((1<<32)-1,32)} {bv(0,32)})' for v in conditions]
        def narrow(value, width):
            return f'(ite (bvsgt {value} {bv((1<<(width-1))-1,32)}) {bv((1<<(width-1))-1,width)} ' \
                   f'(ite (bvslt {value} {bv((1<<32)-(1<<(width-1)),32)}) {bv(1<<(width-1),width)} ' \
                   f'((_ extract {width-1} 0) {value})))'
        words = [narrow(x, 16) for x in lanes]
        if bits == 8:
            words = [narrow(f'((_ sign_extend 16) {x})', 8) for x in words]
        pack = join('concat', list(reversed(words)))
        mask = join('concat', [f'((_ extract {i} {i}) p)' for i in range(127, 0, -8)])
        # Unroll the minimum set-bit index and the independent scalar result.
        first_lane = bv(4*n, 32)
        for i in reversed(range(n)):
            first_lane = f'(ite {conditions[i]} {bv(4*i,32)} {first_lane})'
        offset = bv(4*n, 32)
        for i in reversed(range(16)):
            offset = f'(ite (= ((_ extract {i} {i}) m) #b1) {bv(i*n//4,32)} {offset})'
        check(f'packed {n} keys: first byte offset including duplicate and miss',
              declarations + f'(define-fun p () (_ BitVec 128) {pack})'
              f'(define-fun m () (_ BitVec 16) {mask})(assert (distinct {first_lane} {offset}))')
        block = bv(4*n,64)
        check(f'final overlap stays inside {n}-key window and covers suffix',
              var('end',64)+var('off',64)+var('x',64)+f"""
              (assert (and (bvuge off {block}) (bvult off end)
                           (bvult (bvsub end off) {block})))
              (define-fun last () (_ BitVec 64) (bvsub end {block}))
              (assert (or (bvugt last off) (bvuge last end)
                          (and (bvuge x off) (bvult x end)
                               (or (bvult x last) (bvuge (bvsub x last) {block})))))""")
    check('ordinary flag update skips only identical stores', var('flags',32)+"""
          (define-fun bit () (_ BitVec 32) #x20000000)
          (define-fun old () (_ BitVec 32) (bvor flags bit))
          (define-fun new () (_ BitVec 32)
              (ite (= #x00000000 (bvand flags bit)) (bvor flags bit) flags))
          (assert (distinct old new))""")
    check('unrestricted copy must still reject flag zero', var('flags',32)+"""
          (assert (distinct (and (distinct (bvand flags #xffffffff) #x00000000)
                                 (= (bvand flags #x00000000) #x00000000))
                            (distinct flags #x00000000)))""")
    # src1 supplies the first two dwords and src2 the remaining two.
    def shuf(a,b,imm):
        fields = []
        for i, reg in enumerate([a,a,b,b]):
            lo = ((imm >> (2*i)) & 3) * 32
            fields.append(f'((_ extract {lo+31} {lo}) {reg})')
        return join('concat',fields[::-1])
    pair1, pair2 = shuf('r0','r1',0xaa), shuf('r2','r3',0xaa)
    packed = shuf(pair1,pair2,0x88)
    expected = join('concat',[f'((_ extract 95 64) r{i})' for i in (3,2,1,0)])
    check('extract four keys at record byte 8, preserving row order',
          ''.join(var(f'r{i}',128) for i in range(4)) + f'(assert (distinct {expected} {packed}))')
    check('four-row lookahead cannot exceed reserved source and destination',
          var('n',32)+var('i',32)+var('cap',32)+"""
          (assert (and (bvsge n #x00000004) (bvsge cap n) (bvsge i #x00000000)
                       (bvsle i (bvsub n #x00000004))))
          (define-fun pos () (_ BitVec 64) ((_ zero_extend 32) i))
          (define-fun after () (_ BitVec 64) ((_ zero_extend 32) (bvadd i #x00000004)))
          (assert (or (bvugt after ((_ zero_extend 32) cap))
                      (distinct (bvmul after (_ bv16 64))
                                (bvadd (bvmul pos (_ bv16 64)) (_ bv64 64)))
                      (bvugt (bvadd (bvmul pos (_ bv4 64)) (_ bv16 64))
                             (bvmul ((_ zero_extend 32) n) (_ bv4 64)))))""")
    check('window prefetch reads only a complete pointer sixteen rows ahead',
          var('n',32)+var('i',32)+"""
          (assert (and (bvsgt n (_ bv0 32)) (bvsge i (_ bv0 32)) (bvslt i n)))
          (define-fun end () (_ BitVec 64) (bvmul ((_ zero_extend 32) n) (_ bv8 64)))
          (define-fun off () (_ BitVec 64) (bvmul ((_ zero_extend 32) i) (_ bv8 64)))
          (define-fun hint () (_ BitVec 64) (bvadd off (_ bv128 64)))
          (assert (bvult hint end))
          (assert (or (bvult hint off) (bvugt (bvadd hint (_ bv8 64)) end)
                      (bvuge (bvadd i (_ bv16 32)) n)))""")
    check('trigger index cannot accept a high-address alias or the empty slot',
          var('first',64)+var('actual',64)+var('entry',32)+"""
          (define-fun delta () (_ BitVec 64) (bvsub actual first))
          (assert (bvule delta (bvsub #x00000000047c5f38 #x00000000044e9a10)))
          (assert (= entry ((_ extract 31 0) delta)))
          (assert (or (= entry #xffffffff)
                      (distinct actual (bvadd first ((_ zero_extend 32) entry)))))""")
    check('reference prefetch within the original positive signed row count',
          var('n',32)+var('j',32)+"""
          (assert (and (bvsgt n #x00000000) (bvsge j #x00000000) (bvslt j n)))
          (define-fun bytes () (_ BitVec 64) (bvmul ((_ zero_extend 32) n) (_ bv32 64)))
          (define-fun pos () (_ BitVec 64) (bvmul ((_ zero_extend 32) j) (_ bv32 64)))
          (define-fun hint () (_ BitVec 64) (bvadd pos (_ bv512 64)))
          (assert (bvult hint bytes))
          (assert (or (bvugt (bvadd hint (_ bv8 64)) bytes)
                      (bvuge (bvadd j (_ bv16 32)) n)
                      (bvule hint pos)))""")
    # One iteration of the ordered four-name search either advances past
    # four unequal lengths or examines exactly the first possible match.
    check('four registry lengths in bounds and first candidate in order',
          var('n',32)+var('i',64)+var('matches',4)+var('k',64)+"""
          (define-fun end () (_ BitVec 64) ((_ zero_extend 32) n))
          (assert (and (bvult i end) (bvule (bvadd i (_ bv4 64)) end)))
          (define-fun step () (_ BitVec 64)
            (ite (= ((_ extract 0 0) matches) #b1) (_ bv0 64)
            (ite (= ((_ extract 1 1) matches) #b1) (_ bv1 64)
            (ite (= ((_ extract 2 2) matches) #b1) (_ bv2 64)
            (ite (= ((_ extract 3 3) matches) #b1) (_ bv3 64) (_ bv4 64))))))
          (define-fun yes ((j (_ BitVec 64))) Bool
            (= #b1 ((_ extract 0 0) (bvlshr ((_ zero_extend 60) matches) j))))
          (assert (or (bvuge (bvadd i (_ bv3 64)) end)
                      (and (bvult k step) (yes k))
                      (and (bvult step (_ bv4 64)) (not (yes step)))))""")
    # Induction step inside the static retention loop. Logical lengths are
    # updated on each row exactly as in the original non-growing insertion.
    check('static retain loop advances to the next reserved 32-byte record',
          var('len',32)+var('cap',32)+var('items',64)+"""
          (assert (and (bvsge len #x00000000) (bvslt len cap)))
          (define-fun after () (_ BitVec 32) (bvadd len #x00000001))
          (define-fun dest ((i (_ BitVec 32))) (_ BitVec 64)
             (bvadd items (bvmul ((_ zero_extend 32) i) (_ bv32 64))))
          (assert (or (bvugt after cap) (bvslt after len)
                      (distinct (dest after) (bvadd (dest len) (_ bv32 64)))))""")
    # A successful query has an enabled first record in the registry
    # with the key's length. At least one attached pointer equals it.
    declarations = var('used',32)+var('first',64)+var('size',64)
    positive, possible = [], []
    for j in range(4):
        declarations += var(f'ptr{j}',64)+var(f'len{j}',64)
        declarations += f'(declare-const reg{j} Bool)(assert (=> (= first ptr{j}) (and reg{j} (= size len{j}))))'
        valid = f'(bvult {bv(j,32)} used)'
        positive.append(f'(and {valid} (= first ptr{j}))')
        possible.append(f'(and {valid} (distinct ptr{j} (_ bv0 64)) reg{j} (= size len{j}))')
    check('short applied list cannot exclude the original winning name',
          declarations + '(assert (and (bvule used (_ bv4 32)) (distinct first (_ bv0 64))))'
          + '(assert (or ' + ' '.join(positive) + '))'
          + '(assert (not (or ' + ' '.join(possible) + ')))')
    # Enumerate *all* BSR intervals for 2 .. INT64_MAX. For integer y
    # strictly above floor(sqrt(n)), floor((y+n//y)/2) is smaller than y
    # and >= floor(sqrt(n)) by AM-GM. At the floor the iteration stops.
    # The original seed also satisfies the lower bound (including n=2,3).
    for k in range(1,63):
        lo, hi = 1 << k, (1 << (k+1))-1
        seed = 2 << (k//2)
        # The first quotient by this power of two is exact by right
        # shift. The numerator stays positive and cannot overflow.
        shift = 1 + (k//2)
        assert 1 <= shift <= 32 and seed == 1 << shift
        assert 2 <= seed + (lo >> shift) <= seed + (hi >> shift) < 1 << 63
        assert (seed + (hi >> shift)) // 2 < seed
        assert hi < seed*seed and seed <= 1 << 32
        assert (lo//2+1)**2 > hi
        assert max(seed, hi//2) + seed + 2 < 1 << 63
    print('checked integer root seed bounds for every positive signed BSR interval')


def ordered_consumer(check,var):
    # 0x11ef520 uses a decreasing two's-complement counter.  A match
    # tests the low 32 bits against 1 before returning SETNE AL.
    check("membership always recognizes a matched legal index",
          var("index",32)+var("count",32)+"""
          (assert (and (bvsgt count #x00000000) (bvult index count)))
          (assert (= (bvneg index) #x00000001))""")
    # A filtered-out first match can execute a failed native membership
    # call where the shortcut goes straight through the null method.
    # The low byte is the entire live state carried into the next row.
    relation = var("old",32)+var("other",32)+var("row",8)+"""
          (define-fun low ((x (_ BitVec 32))) (_ BitVec 8) ((_ extract 7 0) x))
          (define-fun success () (_ BitVec 32) ((_ zero_extend 24) row))
          (define-fun slot ((x (_ BitVec 32)) (called Bool) (ok Bool)) (_ BitVec 32)
              (ite ok success (ite called ((_ zero_extend 24) (low x)) x)))
          (declare-const left Bool) (declare-const right Bool)
          (assert (= (low old) (low other)))"""
    check("failed membership preserves the live slot for any later row",
          relation+"(assert (distinct (low (slot old left false)) (low (slot other right false))))")
    # Membership and the winning name are different predicates. Connect
    # the earlier no-false-negative lemma to the caller's BL and EDX.
    step = relation+"""
          (declare-const first Bool) (declare-const keep Bool)
          (declare-const member Bool) (declare-const disabled (_ BitVec 8))
          (define-fun called ((found Bool)) Bool
              (and found (distinct disabled #x01) (= disabled #x00)))
          (define-fun ok ((found Bool)) Bool (and (called found) member))
          (define-fun stop ((found Bool)) Bool
              (= (ite (called found) (bvxor (ite member #x01 #x00) #x01) #x01) #x00))
          (define-fun hit () Bool (and keep first))
          (define-fun native () (_ BitVec 32) (slot old (called first) (ok first)))
          (define-fun patched () (_ BitVec 32) (slot other (called hit) (ok hit)))"""
    check("name lookup: same loop exit and live return bytes, even when calls differ",
          step+"""(assert (=> (and first member) keep))
          (assert (or (distinct (stop first) (stop hit))
              (distinct (stop first) (ok first))
              (ite (stop first) (distinct native patched)
                                (distinct (low native) (low patched)))))""")
    check("negative control: a lost attached winner changes the caller result",
          step+"(assert (and first member (not keep) (distinct (stop first) (stop hit))))","sat")
    check("negative control: comparing dead slot bytes would report a difference",
          relation+"""(assert (= old #x12345678))
          (assert (distinct (slot old true false) (slot old false false)))""","sat")
    check("applied row address and termination use the same positive count",
          var("count",32)+var("index",32)+"""
          (assert (and (bvsgt count #x00000000) (bvult index count)))
          (define-fun i () (_ BitVec 64) ((_ zero_extend 32) index))
          (define-fun n () (_ BitVec 64) ((_ zero_extend 32) count))
          (define-fun addr ((x (_ BitVec 64))) (_ BitVec 64) (bvmul x (_ bv40 64)))
          (define-fun native () (_ BitVec 64) (bvsub (bvneg i) (_ bv1 64)))
          (assert (or (bvuge (addr i) (addr n))
                      (distinct (= native (bvneg n)) (= (bvadd (addr i) (_ bv40 64)) (addr n)))))""")


def copy_contract(check, var, bv):
    """The fast copy assumes valid, non-wrapping allocations and stable definitions."""
    # Pick arbitrary individual bytes from the input and each output. The
    # actual two unsigned branches allow touching ranges, never aliasing.
    for stride in (4, 16):
        spans = (var('n',32)+var('src',64)+var('dst',64)+var('x',64)+var('y',64)+f"""
            (assert (bvsge n (_ bv4 32)))
            (define-fun len () (_ BitVec 64) ((_ zero_extend 32) n))
            (define-fun a () (_ BitVec 64) (bvshl len (_ bv4 64)))
            (define-fun b () (_ BitVec 64) (bvmul len {bv(stride,64)}))
            (define-fun s () (_ BitVec 64) (bvadd src a))
            (define-fun d () (_ BitVec 64) (bvadd dst b))
            (assert (and (bvugt s src) (bvugt d dst) (bvult x a) (bvult y b)))
            (assert (= (bvadd src x) (bvadd dst y)))""")
        check(f'copy input disjoint from accepted stride-{stride} output',
              spans + '(assert (or (bvule s dst) (bvule d src)))')
        if stride==4:
            check('negative control: ID bound shortened by one byte',
                  spans + '(assert (or (bvule s dst) (bvule (bvsub d (_ bv1 64)) src)))', 'sat')

    # Induction step. Before the group the two sizes equal i. Track the
    # provenance of an arbitrary output slot, including untouched padding.
    # Any rejecting row returns the *entire* group to scalar code. Model
    # four iterations after that handoff, not just a count of accepted rows.
    def group(broken):
        model = var('passes',4)+var('i',32)+var('n',32)+var('slot',32)+"""
            (assert (and (bvsge n (_ bv4 32)) (bvsge i (_ bv0 32))
                         (bvsle i (bvsub n (_ bv4 32)))))
            (define-fun fast () Bool (= passes #xf))
            (define-fun put ((at (_ BitVec 32)) (input (_ BitVec 32)) (old (_ BitVec 32)))
                (_ BitVec 32) (ite (= at slot) input old))"""
        for label in ('scalar','patched'):
            # -1 means that the slot retains its original bytes.
            pos, origin = 'i', '#xffffffff'
            for j in range(4):
                accept = f'(= ((_ extract {j} {j}) passes) #b1)'
                if label=='patched':
                    accept = f'(or fast {accept})'
                    if broken and j==0:
                        accept = 'fast'  # skip first row on partial rejection
                row = f'(bvadd i {bv(j,32)})'
                dst = f'(ite fast {row} {pos})' if label=='patched' else pos
                new, idx = f'{label}_row{j}', f'{label}_end{j}'
                model += f'(define-fun {new} () (_ BitVec 32) (ite {accept} (put {dst} {row} {origin}) {origin}))'
                model += f'(define-fun {idx} () (_ BitVec 32) (ite {accept} (bvadd {pos} (_ bv1 32)) {pos}))'
                origin, pos = new, idx
        return model + """
            (assert (or (distinct scalar_row3 patched_row3)
                        (distinct scalar_end3 (ite fast (bvadd i (_ bv4 32)) patched_end3))
                        (bvugt scalar_end3 n)))"""
    check('copy preserves output order and length through a four-row fallback', group(False))
    check('negative control: resume one row too late', group(True), 'sat')


def search_progress(check, var, bv):
    """Induction on the first untested position in a positive length array.

    The original preheader and the exact block shapes are checked in
    search.py. On a nonempty equality mask the packed code returns the
    first hit, or the scalar code resumes at the same offset. Here we
    check every successor of an empty block. The sentinel for no match
    is the end offset, never an address to read.
    """
    for step, count in ((1, 8), (4, 8), (4, 16)):
        span = bv(step*count,64)
        model = var('n',32) + var('i',32) + var('answer',32) + f"""
            (assert (and (bvsgt n (_ bv0 32)) (bvult i n)
                         (bvule i answer) (bvule answer n)))
            (define-fun pos ((x (_ BitVec 32))) (_ BitVec 64)
                (bvmul ((_ zero_extend 32) x) {bv(step,64)}))
            (define-fun end () (_ BitVec 64) (pos n))
            (define-fun off () (_ BitVec 64) (pos i))
            (define-fun first () (_ BitVec 64) (pos answer))
            (define-fun next () (_ BitVec 64) (bvadd off {span}))
            (define-fun ahead () (_ BitVec 64) (bvadd next {span}))
            (define-fun last () (_ BitVec 64) (bvsub end {span}))
            (assert (and (bvule next end) (bvule next first)))"""
        check(f'empty {step}x{count} block preserves first match and makes progress',
              model + f"""
            (assert (or (bvule next off) (bvule ahead next)
                        (and (= next end) (distinct answer n))
                        (and (bvult next end) (bvugt ahead end)
                             (or (bvule last off) (bvuge last next)
                                 (bvugt last first)
                                 (distinct (bvadd last {span}) end)))
                        (and (bvule ahead end)
                             (or (bvuge next end) (bvugt next first)))))""")
        if count == 16:
            # In the OR-reduction kernel a failed second 64-byte guard
            # uses ahead-32, not off+32, to select the smaller block.
            check('economy handoff to the smaller block or scalar remainder',
                  model + """
                (assert (bvugt ahead end))
                (define-fun left () (_ BitVec 64) (bvsub end next))
                (define-fun test () (_ BitVec 64) (bvsub ahead (_ bv32 64)))
                (assert (or (distinct (bvule test end) (bvuge left (_ bv32 64)))
                            (bvuge left (_ bv64 64)) (bvule test next)))""")
            check('negative control: wrong economy remainder base',
                  model + """
                (assert (bvugt ahead end))
                (assert (distinct (bvule (bvadd off (_ bv32 64)) end)
                                  (bvuge (bvsub end next) (_ bv32 64))))""", 'sat')


def mark_interleavings(check, var):
    """An ordinary OR is allowed to read and publish at separate times.

    Model one aligned flag word. An arbitrary number of other writers
    can set bit 29. Readers observe word values, not bus transactions.
    This does not establish that other writes never occur in the game.
    """
    word = var("initial",32)+var("read",32)+var("now",32)+"""
        (define-fun bit () (_ BitVec 32) #x20000000)
        (define-fun marked ((x (_ BitVec 32))) (_ BitVec 32) (bvor x bit))
        (define-fun valid ((x (_ BitVec 32))) Bool
            (or (= x initial) (= x (marked initial))))
        (assert (valid read))
        (assert (valid now))"""
    check("marker-only writers publish the same word even after a stale read",word+"""
        (assert (or (not (valid (marked read)))
                    (distinct (marked read) (marked initial))
                    (distinct (marked read) (marked now))))""")
    # Once a reader observes the bit, no permitted pending or new store
    # can clear it. This is the monotonicity step for any finite history.
    check("delayed marker stores preserve all previously set bits",word+"""
        (assert (distinct (bvand now (marked read)) now))""")
    check("after a hit every omitted marker write leaves the word unchanged",word+"""
        (assert (distinct (bvand read bit) #x00000000))
        (assert (= (bvor now read) now))
        (assert (distinct (marked read) now))""")
    # Counterexample to the stronger claim without exclusion of other
    # writers. A byte OR at +0xa8 can introduce bit 6 between a read and
    # a delayed store of the old value. No such race is presumed to occur.
    check("negative control: concurrent bit 6 setter invalidates a stale store",var("x",32)+"""
        (assert (= x #x20000000))
        (define-fun intervening () (_ BitVec 32) (bvor x #x00000040))
        (assert (distinct intervening (bvor x #x20000000)))""","sat")


def marker_with_clears(check, var):
    """Local value induction for a marked row subject to bit-2 clears.

    Every pending clear has read one of the two reachable words.
    No pending marker that read a set bit 2 may publish after that bit
    was cleared. The last check exhibits why that proviso is needed.
    """
    family = var("initial",32)+var("read",32)+var("now",32)+"""
        (define-fun bit () (_ BitVec 32) #x20000000)
        (define-fun clear ((v (_ BitVec 32))) (_ BitVec 32) (bvand v #xfffffffb))
        (define-fun valid ((v (_ BitVec 32))) Bool (or (= v initial) (= v (clear initial))))
        (assert (= (bvand initial bit) bit))
        (assert (valid read))
        (assert (valid now))
        (define-fun byte_store () (_ BitVec 32)
            (concat ((_ extract 31 8) now) (bvand ((_ extract 7 0) read) #xfb)))"""
    check("byte and word clears converge even after a stale clear operand",family+"""
        (assert (or (distinct byte_store (clear initial))
                    (distinct (clear read) (clear initial))
                    (distinct (clear now) (clear initial))))""")
    check("all reachable words hit the marker and keep the low-byte query",family+"""
        (assert (or (distinct (bvand read bit) bit)
                    (distinct (bvand now #x00000020) (bvand initial #x00000020))))""")
    # A published clear never reverses. Exclude just the crossing store,
    # allowing multiple concurrent same-value writes on either side.
    ordered = family+"""
        (assert (= (bvand read now) now))
        (assert (not (and (distinct (bvand read #x00000004) #x00000000)
                          (= (bvand now #x00000004) #x00000000))))"""
    check("marker publication within a clear epoch preserves the current word",ordered+"""
        (assert (distinct (bvor read bit) now))""")
    check("negative control: delayed marker can reverse a real bit 2 clear",family+"""
        (assert (= initial #x20000107))
        (assert (= read initial))
        (assert (= now (clear initial)))
        (assert (and (= now #x20000103) (distinct (bvor read bit) now)))""","sat")
