// Local synthetic inputs to the five complete stock callers. Only named
// external answers are supplied by the driver. Unknown paths stop the test.
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string_view>
#include <type_traits>

using W=std::uint64_t;
using S=std::int64_t;
using Id=std::uint32_t;
using Byte=unsigned char;
using Name=std::string_view;
constexpr unsigned Rows=64;
constexpr W Unit=32768;
constexpr S Scale=100000;
constexpr Id Generation=0x15000000;

template<std::size_t Size> struct Block {
    alignas(16) Byte bytes[Size];
    template<class T> void set(std::size_t at,T value) {
        static_assert(std::is_trivially_copyable_v<T>);
        if (at+sizeof(T)>Size) std::abort();
        std::memcpy(bytes+at,&value,sizeof(T));
    }
};

template<class T> static T get(const void *p,std::size_t at) {
    T value;
    std::memcpy(&value,static_cast<const Byte*>(p)+at,sizeof(T));
    return value;
}

struct Slot { W unused; void *ptr; };
struct Database { W pad[3]; Slot *slots; Id count; };
struct Row { W unused; Id id; Id pad[3]; };
struct List { W unused; Row *rows; Id cap,count; };
static_assert(sizeof(Slot)==16 && sizeof(Row)==24 && sizeof(List)==24);
using Country=Block<0x3420>;
using Fleet=Block<0x1280>;
using Object=Block<0x1060>;
using Target=Block<0x20>;
using Host=Block<0x1270>;
using Group=Block<0x1a0>;

extern "C" {
S* fixed_value(S*,const S*);
Fleet* select_parent(Host*,Id,void*,Id,Id,Id,Id);
S* clamp_parent(S*,Object*,Id);
W threshold_parent(const S*,const S*);
S* initial_parent(S*,List*,Id);
S* total_parent(S*,Group*);

extern Database *fleet_db,*country_db,*target_db;
extern Country *empty_country;
extern Fleet *empty_fleet;
extern Target *empty_target;
extern S coefficient;
}

static constexpr S samples[]={
    INT64_MIN,INT64_MIN+1,-700000000001,-100001,-100000,-99999,-3125,-4,-1,0,1,3,4,3125,99999,
    100000,100001,100004,INT64_MAX-1,INT64_MAX};
static constexpr unsigned N=sizeof(samples)/sizeof(samples[0]);
static W convert(S value) {
    return W((__int128(value)*32768)/Scale);
}

static unsigned instance;
static const char *current;
static bool observing;
[[noreturn]] static void error(const char *why) {
    std::fprintf(stderr,"%s %u %s\n",current?current:"init",instance,why);
    std::exit(9);
}

static W clock_ns() {
    timespec t{};
    if(clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t)) error("time");
    return static_cast<W>(t.tv_sec)*1000000000+static_cast<W>(t.tv_nsec);
}

static Country countries[Rows],fallback_country;
static Fleet fleets[Rows],fallback_fleet;
static Target target,fallback_target;
static Object objects[Rows];
static Group group;
static Host host;
static Slot fleet_slots[Rows],country_slots[Rows],target_slots[1];
static Database countries_db{{},country_slots,Rows};
static Database fleets_db{{},fleet_slots,Rows};
static Database targets_db{{},target_slots,1};
static Id indices[Rows];
static Row rows[Rows];
static List lists[2];
static Block<0x30> shelf;
static Byte levels[2*264];
static W object_vmt[4],target_vmt[9];
static void* resolved_target;
static unsigned queries;

extern "C" [[noreturn]] void forbidden() { error("unplanned external call"); }
extern "C" Id context_value(void*,Id) { return 0; }
extern "C" Id role(const Country *row,void*) { return get<Id>(row,0x30); }
extern "C" Id skip(const Fleet *row,Id) { return get<Byte>(row,0x40); }
extern "C" Id allowed(const Fleet *row) { return get<Byte>(row,0x41); }
extern "C" Id ready(const Fleet *row,Id) { return get<Byte>(row,0x42); }
extern "C" Id need_limit(const Fleet *row,Id) { return get<Byte>(row,0x43); }
extern "C" Id owner(const Fleet *row) { return get<Id>(row,0x44); }
extern "C" S* response(S *out,const Fleet *row,Id) {
    *out=get<S>(row,0x48);
    return out;
}
extern "C" void* get_shelf(const void* area) { return get<void*>(area,8); }
extern "C" Id is_special(void* arg) {
    if (observing) { resolved_target=arg; ++queries; }
    return 0;
}

struct Tape {
    struct Entry { W site; S value; };
    Entry events[Rows];
    unsigned length;
    void note(W pc,S x) {
        if(length>=Rows) error("too many expected visits");
        events[length++]={pc,x};
    }
};
static Tape expected;
static unsigned cursor;
static W sequence;

extern "C" [[gnu::noinline]] S* record_value(S *destination,const S *source) {
    W site=W(__builtin_return_address(0))-5;
    if (!observing || cursor>=expected.length) error("unexpected conversion");
    Tape::Entry next=expected.events[cursor++];
    if (site!=next.site || *source!=next.value) error("source or site");
    S *result=fixed_value(destination,source);
    if (result!=destination || W(*result)!=convert(next.value)) error("conversion result");
    sequence=std::rotl(sequence,7)+site+W(next.value)+std::rotl(W(*result),29);
    return result;
}

template<class Run>
[[gnu::noinline]] W repeat(unsigned count,Run call) {
    W digest=0;
    for (unsigned i=0;i<count;++i) {
        W value=call(i&(Rows-1));
        digest=std::rotl(digest,7)+value;
    }
    return digest;
}

template<class Model,class Run>
static void measure(const char *name,unsigned max_rows,Model predict,Run call) {
    current=name;
    unsigned count=(1U<<21)/std::max(1U,max_rows);
    count-=count%Rows;
    W expected_outputs[Rows],tally=0;
    sequence=0;
    for (unsigned i=0;i<Rows;++i) {
        instance=i;
        cursor=expected.length=queries=0;
        resolved_target=nullptr;
        expected_outputs[i]=predict(i);
        tally+=expected.length;
        if (observing) {
            W value=call(i);
            if (value!=expected_outputs[i]) error("parent result");
            if (cursor!=expected.length) error("missing conversion");
        }
    }
    W reference=repeat(count,[&](unsigned i){return expected_outputs[i];});
    W elapsed=0;
    if (!observing) {
        W warm=repeat(count,call);
        W start=clock_ns();
        W result=repeat(count,call);
        elapsed=clock_ns()-start;
        if (warm!=reference || result!=reference || !elapsed) error("timing result");
    }
    std::printf("%s %u %u %llu %llu %llu %llu\n",name,max_rows,count,
                static_cast<unsigned long long>(tally),static_cast<unsigned long long>(sequence),
                static_cast<unsigned long long>(reference),static_cast<unsigned long long>(elapsed));
}

static void setup() {
    country_db=&countries_db;
    fleet_db=&fleets_db;
    target_db=&targets_db;
    empty_country=&fallback_country;
    empty_fleet=&fallback_fleet;
    empty_target=&fallback_target;
    fallback_country.set(0x3408,S(-100001));
    fallback_country.set(0x33c8,S(-7));
    fallback_country.set(0x30,Id(0));
    fallback_fleet.set(0x40,Byte(1));
    country_slots[0]={0,&countries[0]};
    target_slots[0]={0,&target};
    target.set(0x10,Generation);
    target_vmt[8]=W(&is_special);
    target.set(0,target_vmt);
    fallback_target.set(0,target_vmt);
    object_vmt[3]=W(&get_shelf);
    shelf.set(0x20,levels);
    shelf.set(0x2c,Id(2));
    S exceptional=777777;
    std::memcpy(levels+264+0x60,&exceptional,8);
    levels[264+0x100]=1;
    group.set(0x188,indices);
    host.set(0x1260,indices);
    host.set(8,Id(42));
    for (unsigned i=0;i<Rows;++i) {
        countries[i].set(0x20,Generation+i);
        countries[i].set(0x30,Id(1));
        fleets[i].set(0x30,Generation+i);
    }
}

static void filter(const char *name,unsigned n,Name shape) {
    host.set(0x126c,n);
    countries_db.count=Rows;
    country_db=&countries_db;
    fleet_db=&fleets_db;
    unsigned stop=n;
    for (unsigned i=0;i<Rows;++i) {
        bool stale=shape=="mixed" && i%5==2;
        bool ignore=shape=="skip" || (shape=="mixed" && i%5==1);
        bool valid=shape!="mixed" || i%5!=3;
        bool request=shape!="bypass";
        bool picked=shape=="first" || ((shape=="last" || shape=="mixed") && i+1==n);
        indices[i]=(Generation+i)^(stale?0x01000000:0);
        fleet_slots[i]={0,&fleets[i]};
        country_slots[i]={0,&countries[i]};
        fleets[i].set(0x40,Byte(ignore));
        fleets[i].set(0x41,Byte(valid));
        fleets[i].set(0x42,Byte(0));
        fleets[i].set(0x43,Byte(request));
        fleets[i].set(0x44,Generation+i);
        fleets[i].set(0x48,picked?S(1):S(-1));
        fleets[i].set(0x1260,Byte(0));
        if (i<n && stop==n && !stale && !ignore && valid && request && picked) stop=i;
    }
    measure(name,n,[&](unsigned){
        for(unsigned i=0;i<n && i<=stop;++i) {
            if (shape=="mixed" && (i%5==1 || i%5==2 || i%5==3)) continue;
            if (shape!="bypass" && shape!="skip") expected.note(0x1769ca3,0);
        }
        return stop==n?W(0):W(stop+1);
    },[&](unsigned){
        Fleet *p=select_parent(&host,1,&group,1,1,1,0);
        return p==empty_fleet?W(0):(W(p)-W(fleets))/sizeof(Fleet)+1;
    });
}

static void clamp(const char *name,Name shape) {
    target_db=shape=="absent"?nullptr:&targets_db;
    S result[Rows];
    bool direct[Rows],zero[Rows],invalid[Rows];
    for (unsigned i=0;i<Rows;++i) {
        direct[i]=shape=="direct" || (shape=="mixed" && i%5==0);
        invalid[i]=shape=="absent" || (shape=="mixed" && i%3==1);
        bool flag=shape=="flag" || (shape=="mixed" && i%5==1);
        bool nonpositive=shape=="nonpositive" || (shape=="mixed" && i%5==2);
        S cached=samples[i%N];
        auto& row=objects[i];
        row.set(0x540,object_vmt);
        row.set(0x548,&shelf);
        row.set(0xa6c,direct[i]?Id(1):(i%3==0?Id(2):(i%3==1?Id(-1):Id(0))));
        row.set(0xb50,Generation^(invalid[i]?0x01000000:0));
        row.set(0x538,std::uint16_t(flag?0x20:0));
        row.set(0x610,nonpositive?S(-1):S(1));
        row.set(0x1040,cached);
        zero[i]=flag || nonpositive;
        result[i]=direct[i]?777777:zero[i]?0:std::max<S>(cached,Unit);
    }
    measure(name,1,[&](unsigned i){
        if (!direct[i]) {
            if (zero[i]) expected.note(0x1c40d48,0);
            else expected.note(0x1c40d6f,Scale);
        }
        return W(result[i]);
    },[&](unsigned i){
        S output=123;
        S *returned=clamp_parent(&output,&objects[i],1);
        if (observing && (returned!=&output || queries!=unsigned(!direct[i]) ||
            (!direct[i] && resolved_target!=(invalid[i]?&fallback_target:&target)))) error("target selection");
        return W(*returned);
    });
    target_db=&targets_db;
}

static void threshold(const char *name,Name shape) {
    coefficient=-48113;
    S x[Rows],y[Rows];
    for (unsigned i=0;i<Rows;++i) {
        S simple=S(i)+1;
        x[i]=shape=="positive"?simple:shape=="negative"?-simple:shape=="limits"?
            samples[i%N]:(i%2?simple:-simple);
        y[i]=samples[(5*i+2)%N];
    }
    measure(name,1,[&](unsigned i){
        expected.note(0x194d6f0,0);
        S scaled=std::bit_cast<S>(W(coefficient)*W(y[i]))>>15;
        return x[i]>0?((W(x[i])&~W(255))|W(x[i]>=scaled)):W(0);
    },[&](unsigned i){return threshold_parent(&x[i],&y[i]);});
}

static void aggregate(const char *name,unsigned n,Name shape,bool each,Id select=1) {
    bool absent=shape=="absent";
    country_db=absent?nullptr:&countries_db;
    group.set(0x194,n);
    lists[select==1?0:1]={0,rows,n,n};
    lists[select==1?1:0]={0,rows,0,0};
    S answers[Rows];
    for (unsigned i=0;i<Rows;++i) {
        unsigned fault=shape=="invalid"?i%4:0;
        Id id=Generation+i;
        if (fault==1) id^=0x01000000;
        if (fault==2) id=Generation+Rows;
        country_slots[i]={0,fault==3?nullptr:&countries[i]};
        rows[i]={0,id,{}};
        indices[i]=id;
        S v=shape=="zero"?S(0):shape=="nonzero"?S(100001)+i:
            shape=="large"?INT64_MAX-i:samples[(i+4)%N];
        countries[i].set(0x3408,v);
        countries[i].set(0x33c8,v);
        answers[i]=(fault || absent)?(each?-100001:-7):v;
    }
    measure(name,n,[&](unsigned){
        W sum=0;
        if (!each) expected.note(0x126cc54,0);
        for (unsigned i=0;i<n;++i) {
            if (each) expected.note(0x17332bb,answers[i]);
            sum+=each?convert(answers[i]):W(answers[i]);
        }
        return sum;
    },[&](unsigned){
        S output=12233;
        S *ret=each?total_parent(&output,&group):initial_parent(&output,lists,select);
        if (observing && ret!=&output) error("sum return");
        return W(*ret);
    });
    country_db=&countries_db;
}

int main(int argc,char**) {
    if (argc!=1 && argc!=2) return 10;
    observing=argc==2;
    setup();
    filter("filter/empty",0,"none");
    filter("filter/skip",7,"skip");
    filter("filter/bypass",7,"bypass");
    filter("filter/first",7,"first");
    filter("filter/one",1,"none");
    filter("filter/last",7,"last");
    filter("filter/miss",32,"none");
    filter("filter/mixed",32,"mixed");
    clamp("clamp/direct","direct");
    clamp("clamp/flag","flag");
    clamp("clamp/nonpositive","nonpositive");
    clamp("clamp/max","max");
    clamp("clamp/absent","absent");
    clamp("clamp/mixed","mixed");
    threshold("threshold/negative","negative");
    threshold("threshold/positive","positive");
    threshold("threshold/mixed","mixed");
    threshold("threshold/limits","limits");
    for(bool each:{false,true}) {
        aggregate(each?"each/empty":"init/empty",0,"none",each);
        aggregate(each?"each/one":"init/one",1,"none",each);
        aggregate(each?"each/seven":"init/seven",7,"none",each,0);
        aggregate(each?"each/mixed":"init/mixed",64,"none",each);
        aggregate(each?"each/invalid":"init/invalid",64,"invalid",each,0);
        aggregate(each?"each/absent":"init/absent",64,"absent",each);
        aggregate(each?"each/large":"init/large",64,"large",each);
    }
    aggregate("each/zero",64,"zero",true);
    aggregate("each/nonzero",64,"nonzero",true);
    return 0;
}
