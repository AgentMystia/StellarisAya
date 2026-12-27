"""Integer certificates for the bounded, division-free terminal expression.

The hot section uses unsigned words. It is reached only after the input's
high half has been classified. All interval endpoints here are inclusive
on the left and exclusive on the right.
"""
from collections import Counter
from hashlib import sha256
from struct import pack

from .root_flow import require


WORD=1<<32
MASK=WORD-1
BASE=2*WORD
P=100250
RADIUS=300
FIRST,LAST=P-RADIUS,P+RADIUS
LO,HI=FIRST**2,LAST**2
SCALE=1<<45
MULTIPLIER=175483154
BIAS=50125
DELTA=LO-BASE
WIDTH=HI-LO


def seed(n):
    return (MULTIPLIER*n>>45)+BIAS


def selected(n):
    require(type(n) is int and 0<=n<WORD*WORD,"not a 64-bit unsigned input")
    return (n>>32)==2 and ((n-DELTA)&MASK)<WIDTH


def result(n):
    require(selected(n),"outside certified band")
    t=seed(n)
    square=t*t
    r=t-int(n<square)
    s=2*t+int(n>=square+t)-int(n<square-1)
    return r,s,s//2


def analytical():
    """Bound the real tangent to sqrt(m), including the shift coefficient.

    Write m=n+1 and y=n*C/D+P/2 with C=MULTIPLIER and D=SCALE.
    The difference to (m+P^2)/(2P) is
    (n*(2PC-D)-D)/(2PD), a strictly increasing affine function.
    Both errors together are strictly below one half, so for t=floor(y)
    we have (t-1/2)^2 < n+1 < (t+1)^2.
    """
    c,d=MULTIPLIER,SCALE
    k=2*P*c-d
    require(P==2*BIAS and d==1<<45 and 0<c<1<<31 and k>0,"tangent parameters")
    low=LO*k-d
    high=(HI-1)*k-d
    # 0 <= sqrt(m)-FIRST <= 600 for every integer m in this band.
    # The tangent error is (sqrt(m)-P)^2/(2P).
    distance=RADIUS**2*d+high
    require(0<=low<=high and distance<P*d,"seed error")
    require(0<LO*c<=(HI-1)*c<1<<63,"signed multiply")
    require(BASE<=LO-1 and HI+LAST<3*WORD and FIRST>1 and 2*LAST+1<WORD,
            "low words do not represent the same high word")
    require(0<=DELTA<1<<31 and 0<WIDTH<1<<31 and DELTA+WIDTH<WORD,"guard wrap")
    return dict(p=P,delta=k,tangent_numerators=[low,high],total_upper_numerator=distance,
                denominator=2*P*d,product_upper=(HI-1)*c,low=LO,stop=HI)


def ceildiv(x,d):
    return -(-x//d)


def bins():
    """Invert the positive affine map exactly. No floating-point operations."""
    for t in range(FIRST,LAST+1):
        a=ceildiv((t-BIAS)*SCALE,MULTIPLIER)
        b=ceildiv((t+1-BIAS)*SCALE,MULTIPLIER)
        yield t,max(a,LO),min(b,HI)


def exhaustive_intervals():
    # For a fixed t there are four maximal pieces where r and the two
    # terminal registers are fixed. Check both bounds of the quotient on
    # the entire piece by integer multiplication, independently of seed().
    pieces=Counter()
    counts=Counter()
    receipt=sha256()
    cursor=LO
    margin=[HI,HI]
    for t,a,b in bins():
        sq=t*t
        require(cursor==a<b<=HI and seed(a)==seed(b-1)==t,"inverse bin",t)
        require(sq-t<=a and b<=sq+2*t,"nearest square",t,a,b)
        require(BASE<=sq-1<=sq+t<3*WORD,"square high word",t)
        margin[0]=min(margin[0],a-(sq-t))
        margin[1]=min(margin[1],sq+2*t-b)
        first=a
        # Before square-1, at square-1, [square,square+t), then the rest.
        for i,stop in enumerate((sq-1,sq,sq+t,b)):
            end=min(b,stop)
            if end<=first:
                continue
            r,s,z=result(first)
            q=s-r
            require(result(end-1)==(r,s,z),"changing comparisons within a piece")
            require(r*r<=first and end<=(r+1)**2,"wrong mathematical root")
            require(q*r<=first and end<=(q+1)*r,"wrong final quotient")
            require(r<=z and 2*z<=s<2*z+2,"wrong folded sum")
            require(z-r in (0,1),"uncovered terminal flags")
            counts[str(i)]+=end-first
            pieces[str(i)]+=1
            receipt.update(pack("<7Q",first,end,t,r,q,s,z))
            first=end
        require(first==b,"uncovered tail",t)
        cursor=b
    require(cursor==HI and sum(counts.values())==WIDTH,"coverage")
    return dict(inputs=WIDTH,bins=LAST-FIRST+1,pieces=dict(pieces),counts=dict(counts),
                one_sided_slack=margin,ordered=receipt.hexdigest())


def certificate():
    return dict(bound=analytical(),cover=exhaustive_intervals(),cost=counts())


def counts():
    """An input-independent bound for the one high-word group we changed.

    Ra already proves d_Ra<=d_v9<=d_stock. The fallback retains d_Ra.
    Only lower bounds on d_v9 and d_stock are needed for instruction cost.
    """
    p=1<<17
    upper=113512
    require((upper-1)**2<3*WORD<=upper**2 and upper<p,"root bound")
    # v9's first estimate is floor((p^2+n)/(2p)), and n>=r^2.
    # Thus it exceeds r even after rounding. Its first division descends.
    require((p-upper)**2>=2*p,"minimum one-step excess")
    # The original post-division estimate is at least floor(y/2).
    require(BASE>>16>upper,"less than sixteen guaranteed descents")
    limits=dict(stock=17,v9=2)
    smaller={}
    # B saves one setup instruction, then two more at Rd's signed gate.
    for site,cut in (("root_a",0),("root_b",3),("root_c",0)):
        extra=int(site=="root_c")
        fast=22-cut+19
        fallback=22-cut+5
        direct={}
        for name,minimum in limits.items():
            initial=(6 if name=="stock" else 19)+extra
            fixed=initial+15*minimum-fast
            tail=initial-fallback+(15-9)*minimum
            require(min(fixed,tail)>0,"unproved instruction saving")
            direct[name]=dict(fast=fixed,fallback=tail)
        smaller[site]=direct
    return dict(high=2,min_divisions=limits,saved_instructions=smaller)
