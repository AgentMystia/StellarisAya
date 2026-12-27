/* Inputs to the observed country resolution at mask 4. Only the valid slot
   is used between timing boundaries. Each fallback has an independent check. */
typedef struct Country {
    uint64_t prefix[4];
    uint32_t id;
    unsigned char padding[0x1e98-0x24];
    const unsigned char *table;
    uint32_t capacity,count;
} Country;
typedef struct {
    uint64_t reserved;
    Country *target;
} Slot;
typedef struct {
    uint64_t reserved[3];
    Slot *entries;
    uint32_t limit;
} Database;
typedef struct __attribute__((packed)) {
    uint64_t reserved,mask;
    uint32_t id;
    uint32_t extra[2];
    Country *cached;
} Scope;

_Static_assert(offsetof(Country,id)==0x20 && offsetof(Country,table)==0x1e98 &&
               offsetof(Country,count)==0x1ea4,"country offsets");
_Static_assert(offsetof(Scope,mask)==8 && offsetof(Scope,id)==16 && offsetof(Scope,cached)==28,"scope");
_Static_assert(offsetof(Database,entries)==24 && offsetof(Database,limit)==32,"database");
_Static_assert(offsetof(Slot,target)==8 && sizeof(Slot)==16,"slot");
extern Database *country_database;
extern Country *empty_country;

#define ACTIVE_SCOPE (&scope)
#define CURRENT (country_database==&database && empty_country==&fallback && \
                 database.entries==rows && database.limit==4 && rows[3].target==&game && \
                 !scope.cached && scope.mask==4 && scope.id==game.id && game.id==0xad000003)
static Database database;
static Slot rows[4];
static Country game,fallback;
static _Alignas(16) Scope scope;
static const unsigned char real_keys[]={0xa1,0x25};
static const unsigned char empty_keys[]={0xe6,0xf8};

static void initialize_country(void) {
    empty_country=&fallback;
    game.table=real_keys;
    fallback.table=empty_keys;
    fallback.count=fallback.capacity=game.count=game.capacity=1;
    scope.mask=4;
    scope.id=0xad000003;
    database.entries=rows;
}

static unsigned prepare_country(int test) {
    /* cache with absent DB, absent DB, bounds, empty, stale, valid */
    scope.cached=test==0 ? &game : 0;
    country_database=test<=1 ? 0 : &database;
    database.limit=test==2 ? 3 : 4;
    rows[3].target=test==3 ? 0 : &game;
    game.id=scope.id ^ (test==4 ? 0x01000000 : 0);
    return test==0 || test==5;
}
