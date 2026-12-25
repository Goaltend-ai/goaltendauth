import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPair, exportJWK, SignJWT} from 'jose';
import {verifier} from './goaltend-identity.mjs';

const issuer='https://portal.example';
const env={GOALTEND_IDENTITY_ISSUER:issuer,GOALTEND_APP_ID:'studio',GOALTEND_ENVIRONMENT:'production'};
const {privateKey,publicKey}=await generateKeyPair('EdDSA');
const root={...await exportJWK(publicKey),kid:'current',alg:'EdDSA',use:'sig'};
async function assertion(changes={},kid='current'){
  const now=Math.floor(Date.now()/1000);
  const token=await new SignJWT({iss:issuer,sub:'member',aud:'studio/production',email:'test@example.org',kid,iat:now,exp:now+60,...changes})
    .setProtectedHeader({typ:'JWT',alg:'EdDSA',kid}).sign(privateKey);
  return {'x-goaltend-identity':token};
}

test('verified requests share a fetch and fail closed for wrong claims',async()=>{
  assert.throws(()=>verifier({}));
  let calls=0;
  const check=verifier(env,async(url,options)=>{
    calls++;
    assert.equal(String(url),issuer+'/.well-known/goaltend-identity.json');
    assert.equal(options.redirect,'error');
    return Response.json({keys:[root]});
  });
  const good=await assertion();
  const expected={issuer,subject:'member',email:'test@example.org'};
  assert.deepEqual(await Promise.all([check(good),check(good)]),[expected,expected]);
  assert.equal(calls,1);
  for (const changes of [{iss:'https://other.example'},{sub:''},{kid:'other'},{aud:'studio/staging'},{email:''},{iat:1,exp:61},{exp:2},{iat:1}])
    assert.equal(await check(await assertion(changes)),null);
  assert.equal(await check({'x-goaltend-user-email':'test@example.org'}),null);
  assert.equal(await check({'x-goaltend-identity':Object.values(good)[0]+',duplicate'}),null);
});

test('empty and duplicate key sets deny access, then refresh after cooldown',async t=>{
  t.mock.timers.enable({apis:['Date'],now:Date.now()});
  let keys=[],calls=0;
  const check=verifier(env,async()=>{calls++;return Response.json({keys})});
  const first=await assertion();
  assert.equal(await check(first),null);
  assert.equal(await check(first),null);
  assert.equal(calls,1);
  t.mock.timers.tick(6000);
  keys=[root,root];
  assert.equal(await check(first),null);
  t.mock.timers.tick(6000);
  keys=[root];
  assert.equal((await check(first))?.subject,'member');
  keys=[{...root,kid:'new'}];
  t.mock.timers.tick(6000);
  assert.equal((await check(await assertion({},'new')))?.subject,'member');
});

test('Goaltend shared identity vectors',async t=>{
  const {readFile}=await import('node:fs/promises');
  const suite=JSON.parse(await readFile(new URL('../testdata/identity.json',import.meta.url)));
  t.mock.timers.enable({apis:['Date'],now:suite.Now*1000});
  for (const tc of suite.Cases) {
    const check=verifier(env,async()=>Response.json({keys:suite.Keys.slice(0,tc.KeyCount)}));
    const result = await check({'x-goaltend-identity':tc.Token});
    assert.equal(await check.verifyService({'x-goaltend-service-identity':tc.Token}, 'POST', '/metrics'), null, tc.Name);
    const res={end(){}};
    await check.protect(()=>assert.fail('probe reached app'))({
      url:'/_goaltend/identity-check',method:'GET',headers:{'x-goaltend-identity':tc.Token}
    },res);
    assert.equal(res.statusCode,tc.Name==='deployment probe'?204:401,tc.Name);
    const e = tc.Expected;
    assert.deepEqual(result,tc.Accept ? {issuer:e.Issuer,subject:e.Subject,email:e.Email} : null,tc.Name);
  }
});

test('limits key response bytes and count', async()=>{
  const good = await assertion();
  const many = Array.from({length:128}, (_,i)=>({...root,kid:String(i)}));
  for (const body of [{keys:[root], padding:'x'.repeat(65536)}, {keys:[root,...many]}]) {
    const check = verifier(env, async()=>Response.json(body));
    assert.equal(await check(good), null);
  }
});

test('shared machine vectors and distinct identity types', async t => {
  const {readFile} = await import('node:fs/promises');
  const suite = JSON.parse(await readFile(new URL('../testdata/service.json', import.meta.url)));
  t.mock.timers.enable({apis:['Date'], now:suite.Now*1000});
  for (const tc of suite.Cases) {
    const check = verifier(env, async () => Response.json({keys:suite.Keys.slice(0,tc.KeyCount)}));
    const headers = {'x-goaltend-service-identity':tc.Token};
    const user = {'x-goaltend-identity':tc.Token};
    const result = await check.verifyService(headers, tc.Method, tc.Target);
    assert.deepEqual(result, tc.Accept ? {issuer,subject:'collector'} : null, tc.Name);
    assert.equal(await check(user), null, tc.Name);
    assert.equal(await check.verifyService({...headers,...user},tc.Method,tc.Target), null, tc.Name);
  }
});

test('protected handler isolates deployment checks',async()=>{
  const verify=verifier(env,async()=>Response.json({keys:[root]}));
  const check='/_goaltend/identity-check';
  const probe=await assertion({sub:'urn:goaltend:identity-check'});
  const member=await assertion();
  assert.equal(await verify(probe),null);
  const handler=verify.protect((req,res,user)=>{
    assert.equal(user.subject,'member');
    res.statusCode=200;
  });
  for (const [headers,url,expected,method='GET'] of [
    [probe,check,204],[probe,check,401,'POST'],[member,check,401],
    [probe,'/',401],[{},'/',401],[member,'/',200]
  ]){
    const res={end(){}};
    await handler({headers,url,method},res);
    assert.equal(res.statusCode,expected);
  }
});
