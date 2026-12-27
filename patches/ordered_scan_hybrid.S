/* Insert in serial_scan after the nonzero-cursor fallback. The normal
   four-way block follows this section. Both loops use the same final
   scalar fallback. Branches after CMP never defer the hit decision. */
.set .Lwide_\site, 0
.ifc \site,econ_category
    .set .Lwide_\site, 8
.endif
.irp cap,cap_dd,cap_de,cap_fc,cap_179
    .ifc \site,\cap
        .set .Lwide_\site, 16
    .endif
.endr

.if .Lwide_\site
    cmp \end, .Lwide_\site*\step
    jb .Lsmall_\site
    sub \end, .Lwide_\site*\step
    .p2align 4
.Lwide_top_\site:
    .irp lane,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \lane < .Lwide_\site
        cmp \size ptr [\base + \off*\scale + \lane*\scale*\step], \key
        je .Lwide_hit_\site\()_\lane
    .endif
    .endr
    add \off, .Lwide_\site*\step
    cmp \off, \end
    jbe .Lwide_top_\site
    lea \end, [\end + .Lwide_\site*\step]
    cmp \end, \off
    je \site\()_miss
    jmp 7f
    .irp lane,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1
    .if \lane < .Lwide_\site
.Lwide_hit_\site\()_\lane:
        lea \off, [\off + \lane*\step]
        jmp .Lwide_hit_\site\()_0
    .endif
    .endr
.Lwide_hit_\site\()_0:
    lea \end, [\end + .Lwide_\site*\step]
    jmp \site\()_hit
.Lsmall_\site:
.endif
