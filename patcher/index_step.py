"""Two-byte alternatives for zero extension in four uniform scope getters."""
from argparse import ArgumentParser
from pathlib import Path
from . import ORIGINAL,build

# type, address of whole function, changed instruction, generation field.
GETTERS=((8,0x16bfc70,0x16bfcad,24),(4,0x16bfd60,0x16bfd9d,32),
         (32,0x16c0040,0x16c007d,16),(2048,0x16c01e0,0x16c0223,16))
LENGTH=96
FORM={"O":bytes.fromhex("89 d2"),"N":bytes.fromhex("66 90"),"E":bytes.fromhex("8d 12")}
IDENTITY={"O":ORIGINAL,"N":"bebe3b2b7a9c9370df0f6441ebe1c3555aff0e90a047be59a9f73516a343fe3e",
          "E":"284d8a79b3c5a0e0c60b85aaa62cb75945de406333e9cac6b4695c7efbdd55e0"}


def assemble(raw,key):
    if build.digest(raw)!=ORIGINAL:
        raise ValueError("expected original")
    data=bytearray(raw)
    for _,_,pc,_ in GETTERS:
        if data[pc:pc+2]!=FORM["O"]:
            raise ValueError("unexpected index operation")
        data[pc:pc+2]=FORM[key]
    if build.digest(data)!=IDENTITY[key]:
        raise ValueError("unexpected product")
    return bytes(data)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    args=cli.parse_args()
    raw=args.stock.read_bytes()
    for k in FORM:
        print(k,build.digest(assemble(raw,k)))
