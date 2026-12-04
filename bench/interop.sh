#!/usr/bin/env bash
# Cross-language interop: each implementation verifies a ledger written by the other.
set -u
D=$(mktemp -d)
node --input-type=module -e "
import * as A from '$PWD/packages/typescript/dist/index.js';
const s=A.Ed25519Signer.generate('cp'); const g=A.Ed25519Signer.generate('gw');
const L=new A.Ledger({ledgerId:'ts',store:await A.JsonlFileStore.open('$D/ts'),checkpointSigner:s,eventSigner:g,bodies:new A.MemoryBodyStore()});
for(let i=0;i<5000;i++){await L.append({stream:'a/s'+(i%3),type:'action.requested',capture_point:'urn:x',actor:{kind:'agent',id:'a'},risk:i%7?'low':'high',body:{i},subject_ref:'s'+(i%9)}); if(i%1000===999) await L.checkpoint();}
console.log('cp='+Buffer.from(s.publicKey()).toString('base64url')+' gw='+Buffer.from(g.publicKey()).toString('base64url'));" > $D/tskeys
python3 - <<P > $D/pykeys
from aial import Ed25519Signer, Ledger, JsonlFileStore
from aial.bodies import MemoryBodyStore
from aial.sign import b64url
s,g=Ed25519Signer.generate('cp'),Ed25519Signer.generate('gw')
L=Ledger('py',JsonlFileStore('$D/py'),s,event_signer=g,bodies=MemoryBodyStore())
for i in range(5000):
    L.append(stream=f'a/s{i%3}',type='action.requested',capture_point='urn:x',actor={'kind':'agent','id':'a'},risk='low' if i%7 else 'high',body={'i':i},subject_ref=f's{i%9}')
    if i%1000==999: L.checkpoint()
print('cp='+b64url(s.public_key())+' gw='+b64url(g.public_key()))
P
read TC TG < <(sed 's/ / /' $D/tskeys); read PC PG < <(cat $D/pykeys)
echo "== Python verifier on TypeScript-written ledger"; python3 -m aial.cli $D/ts --key $TC --key $TG; echo "exit $?"
echo "== TypeScript verifier on Python-written ledger"; node packages/typescript/dist/cli.js $D/py --key $PC --key $PG; echo "exit $?"
sed -i '2500s/action.requested/action.blocked/' $D/ts/events.jsonl
echo "== Python verifier on tampered TypeScript ledger (event 2499 type edited)"; python3 -m aial.cli $D/ts --key $TC --key $TG | head -3; echo "exit ${PIPESTATUS[0]}"
rm -rf $D
