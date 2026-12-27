/* Experimental selection inside serial_scan, after QUAD_SCANS.
   The input width, key, TEST guard, CMP/JE order, fallback and exact
   hit restoration all come from the same scalar macro as v21b. */
.set .Lalign_\site, 4
.ifc \site,econ_category
    .set .Llanes_\site, ECON_LANES
    .set .Lalign_\site, ECON_ALIGN
.endif
.ifc \site,econ_resource
    .set .Llanes_\site, RESOURCE_LANES
    .set .Lalign_\site, ECON_ALIGN
.endif
.ifc \site,cap_fc
    .set .Llanes_\site, CAP_LANES
.endif
.ifc \site,cap_de
    .set .Llanes_\site, CAP_LANES
.endif
.ifc \site,cap_dd
    .set .Llanes_\site, CAP_LANES
.endif
.ifc \site,cap_179
    .set .Llanes_\site, CAP_LANES
.endif
