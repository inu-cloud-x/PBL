package lab.channelguard;

import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.lang.management.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import org.hyperledger.fabric.sdk.*;

/** Evaluation-only harness. Loads the frozen SDK, Main, Enforcer and Integrity classes. */
public final class Strengthening {
    static final ObjectMapper JSON=Integrity.JSON;
    static final Path ROOT=Path.of(System.getenv().getOrDefault("CG_STRENGTH_ROOT","/tmp/cg-strength-20261129T054652Z"));
    static final Path OUT=ROOT.resolve("outputs"),NORMAL=ROOT.resolve("normal");
    static final String RUN="20261129T054652Z";
    static Enforcer.Policy policy() throws Exception{return Enforcer.Policy.load(Main.POLICY.resolve("d1.json"));}
    static void save(String file,Object value)throws Exception {Path p=OUT.resolve(file);Files.createDirectories(p.getParent());JSON.writerWithDefaultPrettyPrinter().writeValue(p.toFile(),value);}
    static void result(Object value)throws Exception {System.out.println("STRENGTH_RESULT "+JSON.writeValueAsString(value));}
    static byte[] bytes(String name)throws Exception{return Files.readAllBytes(Main.ART.resolve(name+".ser"));}
    static boolean d1(String b){return Set.of("B2","B4","B5").contains(b);}
    static boolean d2(String b){return Set.of("B3","B4","B5").contains(b);}
    static ObjectNode context(String channel,int revision)throws Exception {ObjectNode c=(ObjectNode)Main.context().deepCopy();c.put("channel",channel);c.put("revision",revision);return c;}
    static Map<String,Object> query(HFClient c,Channel ch,String id)throws Exception {
        long t=System.nanoTime();JsonNode ledger=JSON.readTree(Main.query(c,ch,id));
        return Map.of("attempted",true,"success",true,"channel",ch.getName(),"ledger",ledger,"latencyMs",(System.nanoTime()-t)/1e6);
    }
    static String id(String prefix){return "s-"+RUN+"-"+prefix+"-"+UUID.randomUUID();}
    static Map<String,Object> transaction(HFClient c,Channel ch,String prefix)throws Exception {
        String asset=id(prefix);List<Object> commits=new ArrayList<>();commits.add(Main.submit(c,ch,"CreateAsset",asset,"blue","1","alice","10"));
        commits.add(Main.submit(c,ch,"UpdateAsset",asset,"red","2","alice","20"));commits.add(Main.submit(c,ch,"TransferAsset",asset,"bob"));
        Map<String,Object> q=query(c,ch,asset);JsonNode n=(JsonNode)q.get("ledger");
        if(!n.path("Owner").asText().equals("bob")||n.path("Size").asInt()!=2)throw new AssertionError("incorrect functional result");
        return Map.of("commits",commits,"query",q,"success",true);
    }
    static Channel restored(HFClient c,String b,byte[] value,byte[] doc,byte[] sig,JsonNode ctx,Enforcer.Policy p,Enforcer.Audit a)throws Exception {
        if(d2(b))return Integrity.restore(c,value,doc,sig,ctx,Integrity.publicKey(Main.POLICY.resolve("verification.der")),p,a,d1(b));
        return d1(b)?Enforcer.restore(c,value,p,a):c.deSerializeChannel(value);
    }
    static Channel normalRestore(HFClient c,String b,String name,Enforcer.Policy p,Enforcer.Audit a)throws Exception {
        return restored(c,b,Files.readAllBytes(NORMAL.resolve(name+".ser")),Files.readAllBytes(NORMAL.resolve(name+".json")),Files.readAllBytes(NORMAL.resolve(name+".sig")),context(name.startsWith("b-")?"channel-b":"channel-a",1),p,a);
    }
    static void health()throws Exception {
        List<Object> rows=new ArrayList<>();for(String name:List.of("channel-a","channel-b")){HFClient c=Main.client();Channel ch=c.deSerializeChannel(bytes(name));ch.initialize();rows.add(Map.of("channel",name,"query",query(c,ch,"seed-"+name)));ch.shutdown(true);}save("health.json",rows);result(rows);
    }
    static void prepareNormal()throws Exception {
        Enforcer.install();Files.createDirectories(NORMAL);List<Object> rows=new ArrayList<>();
        for(String name:List.of("a-multi","b-multi","a-single","b-single","a-roles","b-keepalive","a-integer-option")) {
            String channel=name.startsWith("b-")?"channel-b":"channel-a";HFClient c=Main.client();Channel ch=c.newChannel(channel);
            int count=name.endsWith("single")?1:2;
            for(int i=1;i<=count;i++) {
                Properties props=Main.endpoint("peer"+i+"-ca.pem","peer"+i,"Org"+i+"MSP");
                if(name.equals("b-keepalive"))props.put("grpc.NettyChannelBuilderOption.keepAliveTime",new Object[]{3L,TimeUnit.MINUTES});
                if(name.equals("a-integer-option"))props.put("grpc.NettyChannelBuilderOption.maxInboundMessageSize",Integer.valueOf(16777216));
                EnumSet<Peer.PeerRole> roles=EnumSet.of(Peer.PeerRole.ENDORSING_PEER,Peer.PeerRole.CHAINCODE_QUERY,Peer.PeerRole.LEDGER_QUERY);
                if(i==1||!name.equals("a-roles"))roles.add(Peer.PeerRole.EVENT_SOURCE);
                ch.addPeer(c.newPeer("peer"+i,"grpcs://peer"+i+".channelguard-fabric.svc.cluster.local:7051",props),Channel.PeerOptions.createPeerOptions().setPeerRoles(roles));
            }
            ch.addOrderer(c.newOrderer("orderer","grpcs://orderer.channelguard-fabric.svc.cluster.local:7050",Main.endpoint("orderer-ca.pem","orderer","OrdererMSP")));
            ch.initialize();Map<String,Object> q=query(c,ch,"seed-"+channel);byte[] data=ch.serializeChannel();Files.write(NORMAL.resolve(name+".ser"),data);ch.shutdown(true);
            Enforcer.Audit profile=new Enforcer.Audit();Channel decoded=Enforcer.scoped(null,profile,true,()->Main.client().deSerializeChannel(data));decoded.shutdown(true);
            rows.add(Map.of("id",name,"channel",channel,"peers",count,"trainingConfiguration",Set.of("a-multi","b-multi","a-single").contains(name),"serializedBytes",data.length,"profile",profile.data(),"query",q));
        }
        save("normal-configurations.json",rows);result(rows);
    }
    // Data-only fixtures: no readObject/readResolve/writeReplace or other hooks.
    static final class Person implements Serializable {String name="alice";long id=1;}
    static final class AssetModel implements Serializable {String id="a";String color="blue";int size=1;}
    static final class Balance implements Serializable {String account="a",currency="TOK";long value=10;}
    static final class Device implements Serializable {String serial="d1",model="test";}
    static final class Event implements Serializable {String topic="events";long offset=4;}
    static final class Measurement implements Serializable {String sensor="s1";double value=1.5;}
    static final class EndpointModel implements Serializable {String host="local";int port=7051;}
    static final class Settings implements Serializable {Map<String,String> settings=Map.of("mode","test");}
    static final class Batch implements Serializable {List<AssetModel> assets=List.of(new AssetModel());}
    static final class Matrix implements Serializable {int[][] cells={{1,2},{3,4}};}
    static final class BinaryRecord implements Serializable {byte[] data={1,2,3};String type="bytes";}
    static final class GraphRoot implements Serializable {Person person=new Person();}
    static final class Envelope implements Serializable {Object body=new Device();}
    enum Status {READY,DONE}
    static final class StateRecord implements Serializable {Status status=Status.READY;}
    static final class Flags implements Serializable {boolean enabled=true,visible=false;}
    static final class ArrayRecord implements Serializable {String[] names={"a","b"};}
    static final class Coordinates implements Serializable {float x=1,y=2;}
    static final class AuditRecord implements Serializable {String actor="test";long sequence=2;}
    static final class MixedModel implements Serializable {Map<String,Object> values=Map.of("label","a","count",7L);}
    static final class TreeNode implements Serializable {String label="root";TreeNode[] children={};}
    static LinkedHashMap<String,Object> corpus() {
        LinkedHashMap<String,Object> x=new LinkedHashMap<>();
        Object[] models={new Person(),new AssetModel(),new Balance(),new Device(),new Event(),new Measurement(),new EndpointModel(),new Settings(),new Batch(),new Matrix(),new BinaryRecord(),new GraphRoot(),new Envelope(),new StateRecord(),new Flags(),new ArrayRecord(),new Coordinates(),new AuditRecord(),new MixedModel(),new TreeNode()};
        for(Object o:models)x.put("model-"+o.getClass().getSimpleName(),o);
        x.put("linked-list-with-person",new LinkedList<>(List.of(new Person())));HashMap<String,Object> map=new HashMap<>();map.put("device",new Device());x.put("hash-map-with-device",map);x.put("object-array-with-asset",new Object[]{new AssetModel()});x.put("nested-approved-collections",new LinkedList<>(List.of(new HashMap<>(Map.of("child",new Event())))));
        x.put("concrete-string-special-case","benign string (native filtering special case)");return x;
    }
    static Map<String,Object> objectAttempt(String b,String test,String category,byte[] data,Enforcer.Policy p,int repeat)throws Exception {
        Map<String,Object> r=new LinkedHashMap<>();r.put("testId",test);r.put("category",category);r.put("configuration",b);r.put("repeat",repeat);r.put("serializedBytes",data.length);r.put("sdkInvoked",false);Enforcer.Audit a=new Enforcer.Audit();
        Channel ch=null;r.put("enforcerInvoked",d1(b));try{HFClient c=Main.client();r.put("sdkInvoked",!d1(b)||data.length<=p.maxBytes());ch=d1(b)?Enforcer.restore(c,data,p,a):c.deSerializeChannel(data);r.put("actualOutcome","RESTORED");r.put("restoredChannel",ch.getName());}
        catch(Exception e){r.put("exception",e.getClass().getName());r.put("message",String.valueOf(e.getMessage()));r.put("actualOutcome",d1(b)&&data.length>p.maxBytes()&&e instanceof IOException?"INPUT_SIZE_REJECTED":a.rejects>0?"NATIVE_FILTER_REJECTED":e instanceof ClassCastException?"POST_READ_TYPE_ERROR":"FORMAT_OR_SDK_ERROR");}
        finally{if(ch!=null)ch.shutdown(true);}r.put("filter",a.data());r.put("filterInvoked",a.calls>0);r.put("restorationCompleted",ch!=null);r.put("transaction",Map.of("attempted",false));return r;
    }
    static void e1(String b,boolean revised)throws Exception {
        Enforcer.install();Enforcer.Policy frozen=policy(),p=revised?Enforcer.Policy.load(ROOT.resolve("reviewed-policy-v2.json")):frozen;
        List<Object> rows=new ArrayList<>();LinkedHashMap<String,Object> fixtures=corpus();
        if(Set.of("B0","B1","B2").contains(b))for(int repeat=1;repeat<=3;repeat++){
            for(var entry:fixtures.entrySet()){String category=entry.getKey().contains("with-")||entry.getKey().equals("nested-approved-collections")?"T5":entry.getValue() instanceof String?"T2_STRING_SPECIAL":"T2_T3_T4";var r=objectAttempt(b,entry.getKey(),category,Main.serial(entry.getValue()),p,repeat);r.put("expectedOutcome",d1(b)&&!(entry.getValue() instanceof String)?"NATIVE_FILTER_REJECTED":"POST_READ_TYPE_ERROR");r.put("fixtureClass",entry.getValue().getClass().getName());rows.add(r);}
            for(var entry:Map.of("invalid-header",new byte[]{1,2,3,4},"truncated-stream",Arrays.copyOf(bytes("channel-a"),128)).entrySet()){var r=objectAttempt(b,entry.getKey(),"T10",entry.getValue(),p,repeat);r.put("expectedOutcome","FORMAT_OR_SDK_ERROR");rows.add(r);}
        }
        for(int repeat=1;repeat<=3;repeat++)for(String name:List.of("a-multi","b-multi","a-single","b-single","a-roles","b-keepalive","a-integer-option")) {
            byte[] data=Files.readAllBytes(NORMAL.resolve(name+".ser"));Enforcer.Audit a=new Enforcer.Audit();Map<String,Object> r=new LinkedHashMap<>();r.put("testId",name);r.put("category","T1");r.put("configuration",b);r.put("repeat",repeat);r.put("expectedOutcome","RESTORED");r.put("sdkInvoked",true);r.put("policyVariant",revised?"reviewed-v2":"frozen-v1");Channel ch=null;
            try{HFClient c=Main.client();ch=normalRestore(c,b,name,p,a);r.put("restorationCompleted",true);ch.initialize();r.put("actualOutcome","RESTORED");r.put("restoredChannel",ch.getName());r.put("ledgerQuery",query(c,ch,"seed-"+ch.getName()));r.put("transaction",Map.of("attempted",true,"result",Main.submit(c,ch,"CreateAsset",id("e1"),"green","1","alice","10")));}
            catch(Exception e){r.put("actualOutcome",a.rejects>0?"NATIVE_FILTER_REJECTED":"SDK_OR_INTEGRITY_ERROR");r.put("exception",e.getClass().getName());r.put("message",String.valueOf(e.getMessage()));r.putIfAbsent("restorationCompleted",false);}
            finally{if(ch!=null)ch.shutdown(true);}r.put("filter",a.data());r.put("filterInvoked",a.calls>0);rows.add(r);
        }
        if(b.equals("B2")) {
            byte[] data=bytes("channel-a");Enforcer.Audit observed=new Enforcer.Audit();Channel c=Enforcer.scoped(null,observed,true,()->Main.client().deSerializeChannel(data));c.shutdown(true);
            for(int repeat=1;repeat<=3;repeat++)for(String dimension:List.of("depth","references","array","input"))for(int offset:List.of(-1,0,1)) {
                long bound=switch(dimension){case "depth"->observed.maxDepth;case "references"->observed.maxReferences;case "array"->observed.maxArray;default->data.length;};bound+=offset;
                Enforcer.Policy bp=new Enforcer.Policy(p.id(),p.classes(),dimension.equals("depth")?bound:p.maxDepth(),dimension.equals("references")?bound:p.maxReferences(),dimension.equals("array")?bound:p.maxArray(),dimension.equals("input")?bound:p.maxBytes());
                var r=objectAttempt(b,dimension+"-limit-offset-"+offset,"T6_T9",data,bp,repeat);r.put("dimension",dimension);r.put("policyLimit",bound);r.put("offset",offset);r.put("expectedOutcome",offset<0?(dimension.equals("input")?"INPUT_SIZE_REJECTED":"NATIVE_FILTER_REJECTED"):"RESTORED");rows.add(r);
            }
        }
        save("e1-"+b+(revised?"-reviewed-v2":"")+".json",rows);result(Map.of("command","e1","configuration",b,"rows",rows.size(),"revised",revised));
    }
    static class Case {
        String id;byte[] bytes,doc,sig;ObjectNode expected;Case(String id,String name)throws Exception{this.id=id;bytes=bytes(name);doc=Files.readAllBytes(Main.ART.resolve(name+".json"));sig=Files.readAllBytes(Main.ART.resolve(name+".sig"));expected=context("channel-a",1);}
    }
    static Case integrityCase(String name)throws Exception {
        String artifact=name.equals("wrong-channel-b")?"channel-b":name.equals("signed-name-mismatch")?"name-mismatch":"channel-a";Case c=new Case(name,artifact);
        switch(name){
            case "tampered": {byte[] needle="channel-a".getBytes(StandardCharsets.US_ASCII);outer:for(int i=0;i<=c.bytes.length-needle.length;i++){for(int j=0;j<needle.length;j++)if(c.bytes[i+j]!=needle[j])continue outer;c.bytes[i+needle.length-1]='b';break;}break;}
            case "invalid-signature": c.sig[0]^=1;break;
            case "revision":case "application":case "namespace":c.doc=Files.readAllBytes(Main.ART.resolve(name+".json"));c.sig=Files.readAllBytes(Main.ART.resolve(name+".sig"));break;
            case "noncanonical":c.doc=JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(JSON.readTree(c.doc));break;
            case "extra-field":ObjectNode n=(ObjectNode)JSON.readTree(c.doc);n.put("extra","field");c.doc=JSON.writeValueAsBytes(n);break;
            case "approved-revision-2":c.doc=Files.readAllBytes(ROOT.resolve("revision-2.json"));c.sig=Files.readAllBytes(ROOT.resolve("revision-2.sig"));c.expected=context("channel-a",2);break;
            case "previously-approved-revision-1":c.expected=context("channel-a",2);break;
            case "approved-channel-b":c=new Case(name,"channel-b");c.expected=context("channel-b",1);break;
        }return c;
    }
    static void e2(String b)throws Exception {
        Enforcer.install();List<Object> rows=new ArrayList<>();PublicKey key=Integrity.publicKey(Main.POLICY.resolve("verification.der"));Enforcer.Policy p=policy();
        for(int repeat=1;repeat<=5;repeat++)for(String test:List.of("approved-a","wrong-channel-b","tampered","invalid-signature","revision","application","namespace","signed-name-mismatch","noncanonical","extra-field","previously-approved-revision-1","approved-revision-2","approved-channel-b")) {
            Case c=integrityCase(test);Map<String,Object> r=new LinkedHashMap<>();r.put("testId",test);r.put("configuration",b);r.put("repeat",repeat);r.put("expectedChannel",c.expected.path("channel").asText());r.put("expectedOutcome",Set.of("approved-a","approved-revision-2","approved-channel-b").contains(test)?"RESTORED":d2(b)?"REJECTED":"RESTORED");
            Enforcer.Audit a=new Enforcer.Audit();Channel ch=null;boolean verified=false;
            if(d2(b)){try{Integrity.verify(c.bytes,c.doc,c.sig,c.expected,key);verified=true;}catch(Exception e){r.put("preverificationException",e.toString());}}
            try{HFClient client=Main.client();ch=restored(client,b,c.bytes,c.doc,c.sig,c.expected,p,a);r.put("sdkInvoked",true);r.put("restorationCompleted",true);r.put("actualOutcome","RESTORED");r.put("actualChannel",ch.getName());r.put("expectedChannelAgreement",ch.getName().equals(c.expected.path("channel").asText()));ch.initialize();Map<String,Object> q=query(client,ch,"seed-"+ch.getName());r.put("ledgerAccess",q);r.put("expectedLedgerAgreement",((JsonNode)q.get("ledger")).path("Color").asText().equals(c.expected.path("channel").asText()));if(Set.of("approved-a","approved-revision-2","approved-channel-b").contains(test))r.put("transaction",transaction(client,ch,"e2"));}
            catch(Exception e){r.put("actualOutcome","REJECTED");r.put("exception",e.getClass().getName());r.put("message",String.valueOf(e.getMessage()));r.put("sdkInvoked",!d2(b)||verified);r.put("restorationCompleted",false);r.put("rejectionStage",d2(b)&&!verified?"PRE_DESERIALIZATION_VERIFICATION":a.rejects>0?"D1_FILTER":"POST_RESTORATION_IDENTITY");r.put("ledgerAccess",Map.of("attempted",false,"success",false));}
            finally{if(ch!=null)ch.shutdown(true);}r.put("filter",a.data());r.put("preverificationPassed",verified);rows.add(r);
        }
        save("e2-"+b+".json",rows);result(Map.of("command","e2","configuration",b,"rows",rows.size()));
    }
    static void alternatives()throws Exception {
        List<Object> rows=new ArrayList<>();String pinned=Integrity.hex(MessageDigest.getInstance("SHA-256").digest(bytes("channel-a")));
        for(int repeat=1;repeat<=5;repeat++)for(String alternative:List.of("NAME_ONLY","HASH_PIN_ONLY","FULL_D2"))for(String test:List.of("approved-a","wrong-channel-b","tampered","invalid-signature","revision","application","namespace","signed-name-mismatch","noncanonical","extra-field")) {
            Case c=integrityCase(test);Map<String,Object> r=new LinkedHashMap<>();r.put("alternative",alternative);r.put("testId",test);r.put("repeat",repeat);Channel ch=null;
            try{HFClient client=Main.client();if(alternative.equals("HASH_PIN_ONLY")&&!pinned.equals(Integrity.hex(MessageDigest.getInstance("SHA-256").digest(c.bytes))))throw new SecurityException("pinned hash mismatch");
                ch=alternative.equals("FULL_D2")?Integrity.restore(client,c.bytes,c.doc,c.sig,c.expected,Integrity.publicKey(Main.POLICY.resolve("verification.der")),policy(),new Enforcer.Audit(),false):client.deSerializeChannel(c.bytes);
                if(alternative.equals("NAME_ONLY")&&!ch.getName().equals("channel-a"))throw new SecurityException("channel name mismatch");r.put("outcome","RESTORED");r.put("actualChannel",ch.getName());}
            catch(Exception e){r.put("outcome","REJECTED");r.put("exception",e.toString());}finally{if(ch!=null)ch.shutdown(true);}rows.add(r);
        }save("alternatives.json",rows);result(Map.of("command","alternatives","rows",rows.size()));
    }
    static Map<String,Long> cpuStat()throws Exception {
        Map<String,Long> out=new TreeMap<>();for(String line:Files.readAllLines(Path.of("/sys/fs/cgroup/cpu.stat"))){String[] a=line.trim().split("\\s+");if(a.length==2)out.put(a[0],Long.parseLong(a[1]));}return out;
    }
    static long memoryCurrent()throws Exception {return Long.parseLong(Files.readString(Path.of("/sys/fs/cgroup/memory.current")).trim());}
    static final class Sampler implements AutoCloseable {
        final List<Map<String,Object>> samples=Collections.synchronizedList(new ArrayList<>());final AtomicBoolean stop=new AtomicBoolean(false),budgetExceeded=new AtomicBoolean(false);volatile String phase="initialization";Thread thread;
        Sampler(){thread=new Thread(()->{while(!stop.get()){try{long mem=memoryCurrent();if(mem>480L*1048576)budgetExceeded.set(true);samples.add(Map.of("epochMs",System.currentTimeMillis(),"phase",phase,"memoryBytes",mem,"heapUsedBytes",ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed(),"cpu",cpuStat()));Thread.sleep(200);}catch(Exception ignored){}}},"eval-resource-sampler");thread.setDaemon(true);thread.start();}
        public void close()throws Exception {stop.set(true);thread.join(2000);}
    }
    static Map<String,Object> timedRestore(String b,Enforcer.Policy p,PublicKey key,JsonNode ctx,boolean warmup)throws Exception {
        HFClient c=Main.client();Enforcer.Audit a=new Enforcer.Audit();long start=System.nanoTime(),t=start;
        byte[] value=Enforcer.boundedRead(Main.ART.resolve("channel-a.ser"),p.maxBytes());byte[] doc=null,sig=null;
        if(d2(b)){doc=Enforcer.boundedRead(Main.ART.resolve("channel-a.json"),8192);sig=Enforcer.boundedRead(Main.ART.resolve("channel-a.sig"),64);}
        double readMs=(System.nanoTime()-t)/1e6;t=System.nanoTime();byte[] verified=value;
        if(d2(b))verified=Integrity.verify(value,doc,sig,ctx,key);
        double manifestMs=d2(b)?(System.nanoTime()-t)/1e6:0;t=System.nanoTime();
        Channel ch=d1(b)?Enforcer.restore(c,verified,p,a):c.deSerializeChannel(verified);
        double sdkMs=(System.nanoTime()-t)/1e6;t=System.nanoTime();
        if(d2(b)){if(!ch.getName().equals(ctx.path("channel").asText()))throw new SecurityException("restored channel mismatch");for(Peer peer:ch.getPeers()){String org=peer.getProperties().getProperty("channelguard.organization","");if(!org.equals(ctx.path("organization").asText())&&!org.equals("Org2MSP"))throw new SecurityException("unexpected peer organization");}}
        double postMs=(System.nanoTime()-t)/1e6,totalMs=(System.nanoTime()-start)/1e6;ch.shutdown(true);
        Map<String,Object> r=new LinkedHashMap<>();r.put("warmup",warmup);r.put("completeRestoreMs",totalMs);r.put("artifactReadingMs",readMs);r.put("manifestVerificationMs",manifestMs);r.put("sdkRestoreMs",sdkMs);r.put("postIdentityMs",postMs);r.put("filterCallbackMs",a.filterNanos/1e6);r.put("filterCalls",a.calls);r.put("sameVerifiedArray",verified==value);r.put("restoredChannel",ch.getName());
        // Diagnostics below are separate overlapping microbenchmarks, not added to path costs.
        t=System.nanoTime();MessageDigest.getInstance("SHA-256").digest(value);r.put("diagnosticSha256Ms",(System.nanoTime()-t)/1e6);
        if(doc==null){doc=Files.readAllBytes(Main.ART.resolve("channel-a.json"));sig=Files.readAllBytes(Main.ART.resolve("channel-a.sig"));}
        Signature verifier=Signature.getInstance("Ed25519");verifier.initVerify(key);verifier.update(doc);t=System.nanoTime();if(!verifier.verify(sig))throw new AssertionError("diagnostic signature");r.put("diagnosticEd25519Ms",(System.nanoTime()-t)/1e6);
        t=System.nanoTime();Integrity.verify(value,doc,sig,ctx,key);r.put("diagnosticCompleteManifestMs",(System.nanoTime()-t)/1e6);return r;
    }
    static void performance(String b,String tag,int concurrency,boolean micro)throws Exception {
        long init=System.nanoTime();Enforcer.install();Enforcer.Policy p=policy();PublicKey key=Integrity.publicKey(Main.POLICY.resolve("verification.der"));JsonNode ctx=Main.context();double protectionInitMs=(System.nanoTime()-init)/1e6;
        List<Object> restores=new ArrayList<>(),warmupRestores=new ArrayList<>();List<Map<String,Object>> transactions=Collections.synchronizedList(new ArrayList<>()),queries=Collections.synchronizedList(new ArrayList<>()),failures=Collections.synchronizedList(new ArrayList<>()),warmup=Collections.synchronizedList(new ArrayList<>());
        Sampler sampler=new Sampler();Map<String,Object> out=new LinkedHashMap<>();
        try {
            if(micro){sampler.phase="restoration-warmup";for(int i=0;i<10;i++)warmupRestores.add(timedRestore(b,p,key,ctx,true));sampler.phase="restoration";for(int i=0;i<50;i++)restores.add(timedRestore(b,p,key,ctx,false));}
            HFClient c=Main.client();Enforcer.Audit a=new Enforcer.Audit();Channel ch=restored(c,b,bytes("channel-a"),Files.readAllBytes(Main.ART.resolve("channel-a.json")),Files.readAllBytes(Main.ART.resolve("channel-a.sig")),ctx,p,a);ch.initialize();
            String[] ids=new String[concurrency];List<Object> preparations=new ArrayList<>();
            sampler.phase="transaction-warmup";
            for(int worker=0;worker<concurrency;worker++){
                ids[worker]=id("perf-"+b+"-"+tag+"-"+worker);preparations.add(Main.submit(c,ch,"CreateAsset",ids[worker],"blue","5","alice","100"));
                for(int i=0;i<5;i++){warmup.add(Main.submit(c,ch,"TransferAsset",ids[worker],i%2==0?"bob":"alice"));warmup.add(query(c,ch,ids[worker]));}
            }
            ExecutorService pool=Executors.newFixedThreadPool(concurrency);CountDownLatch go=new CountDownLatch(1);List<Future<?>> fs=new ArrayList<>();
            for(int worker=0;worker<concurrency;worker++){final int w=worker;fs.add(pool.submit(()->{try{go.await();for(int i=w;i<50;i+=concurrency){if(sampler.budgetExceeded.get())throw new IOException("container memory safety budget exceeded");String owner=((i/concurrency)%2==0)?"bob":"alice";long begin=System.nanoTime();try{Map<String,Object> tx=new LinkedHashMap<>(Main.submit(c,ch,"TransferAsset",ids[w],owner));tx.put("request",i);tx.put("worker",w);transactions.add(tx);Map<String,Object> q=new LinkedHashMap<>(query(c,ch,ids[w]));q.put("request",i);q.put("worker",w);q.put("expectedOwner",owner);q.put("expectedOwnerAgreement",((JsonNode)q.get("ledger")).path("Owner").asText().equals(owner));queries.add(q);}catch(Exception e){failures.add(Map.of("request",i,"worker",w,"exception",e.toString(),"latencyMs",(System.nanoTime()-begin)/1e6));}}}catch(Exception e){failures.add(Map.of("worker",w,"exception",e.toString()));}}));}
            com.sun.management.OperatingSystemMXBean os=(com.sun.management.OperatingSystemMXBean)ManagementFactory.getOperatingSystemMXBean();Map<String,Long> before=cpuStat();long cpu=os.getProcessCpuTime(),start=System.nanoTime();sampler.phase="transactions";go.countDown();
            for(Future<?> f:fs)f.get(180,TimeUnit.SECONDS);double seconds=(System.nanoTime()-start)/1e9,cpuSeconds=(os.getProcessCpuTime()-cpu)/1e9;Map<String,Long> after=cpuStat();sampler.phase="final-query";pool.shutdown();
            List<Object> finals=new ArrayList<>();for(String asset:ids)finals.add(query(c,ch,asset));ch.shutdown(true);
            out.put("configuration",b);out.put("runTag",tag);out.put("concurrency",concurrency);out.put("measurementJVM",Map.of("pid",ProcessHandle.current().pid(),"startTimeMs",ManagementFactory.getRuntimeMXBean().getStartTime(),"maxHeapBytes",Runtime.getRuntime().maxMemory(),"inputArguments",ManagementFactory.getRuntimeMXBean().getInputArguments()));
            out.put("protectionInitMs",protectionInitMs);out.put("restorations",restores);out.put("warmupRestorations",warmupRestores);out.put("warmupTransactionsAndQueries",warmup);out.put("preparations",preparations);out.put("transactions",transactions);out.put("queries",queries);out.put("failures",failures);out.put("finalLedgerQueries",finals);out.put("offeredRequests",50);out.put("committedTransactions",transactions.size());out.put("measuredQueries",queries.size());out.put("seconds",seconds);out.put("offeredRequestRate",50/seconds);out.put("committedTPS",transactions.size()/seconds);out.put("processCpuSeconds",cpuSeconds);out.put("processCpuCores",cpuSeconds/seconds);out.put("containerCpuCores",(after.get("usage_usec")-before.get("usage_usec"))/1e6/seconds);out.put("cpuBefore",before);out.put("cpuAfter",after);out.put("cpuMax",Files.readString(Path.of("/sys/fs/cgroup/cpu.max")));out.put("memoryEndBytes",memoryCurrent());out.put("kernelContainerMemoryPeakBytes",Files.readString(Path.of("/sys/fs/cgroup/memory.peak")).trim());out.put("memoryBudgetExceeded",sampler.budgetExceeded.get());
            out.put("guardedStartupRestoreFilter",a.data());out.put("artifactSha256",Integrity.hex(MessageDigest.getInstance("SHA-256").digest(bytes("channel-a"))));out.put("policyContext",ctx);
        }finally{sampler.close();}
        out.put("resourceSamples",sampler.samples);save("performance-"+b+"-"+tag+".json",out);result(Map.of("configuration",b,"tag",tag,"committed",out.get("committedTransactions"),"tps",out.get("committedTPS"),"failures",failures.size()));
    }
    static void functionalPrepare()throws Exception {
        HFClient c=Main.client();Channel ch=Main.channel(c,"channel-a");ch.initialize();Files.createDirectories(OUT);Files.write(OUT.resolve("functional-created.ser"),ch.serializeChannel());save("functional-created.json",Map.of("channelCreation",true,"initialization",true,"serialization",true,"ledgerQuery",query(c,ch,"seed-channel-a")));ch.shutdown(true);result(Map.of("functionalPreparation",true));
    }
    static void functional(String b,String stage,String existing)throws Exception {
        Enforcer.install();HFClient c=Main.client();Enforcer.Audit a=new Enforcer.Audit();byte[] data=Files.readAllBytes(ROOT.resolve("functional-approved.ser")),doc=Files.readAllBytes(ROOT.resolve("functional-approved.json")),sig=Files.readAllBytes(ROOT.resolve("functional-approved.sig"));
        Channel ch=restored(c,b,data,doc,sig,Main.context(),policy(),a);ch.initialize();List<Object> operations=new ArrayList<>();String asset=existing.equals("new")?id("functional-"+b):existing;
        if(stage.equals("initial")){operations.add(Main.submit(c,ch,"CreateAsset",asset,"blue","1","alice","10"));operations.add(query(c,ch,asset));operations.add(Main.submit(c,ch,"UpdateAsset",asset,"red","2","alice","20"));operations.add(query(c,ch,asset));operations.add(Main.submit(c,ch,"TransferAsset",asset,"bob"));operations.add(query(c,ch,asset));}
        else {operations.add(query(c,ch,asset));if(stage.equals("recreation"))operations.add(Main.submit(c,ch,"TransferAsset",asset,"carol"));}
        Map<String,Object> finalQuery=query(c,ch,asset);JsonNode normalized=((JsonNode)finalQuery.get("ledger")).deepCopy();((ObjectNode)normalized).remove("ID");
        Map<String,Object> row=Map.of("configuration",b,"stage",stage,"assetID",asset,"operations",operations,"finalQuery",finalQuery,"normalizedLedger",normalized,"filter",a.data());save("functional-"+b+"-"+stage+".json",row);ch.shutdown(true);result(row);
    }
    static void regressionChecks()throws Exception {
        Enforcer.install();Map<String,Object> fixture=objectAttempt("B2","final-person-fixture","T2",Main.serial(new Person()),policy(),1);
        if(!fixture.get("actualOutcome").equals("NATIVE_FILTER_REJECTED"))throw new AssertionError("final D1 check");
        Case wrong=integrityCase("wrong-channel-b");Enforcer.Audit a=new Enforcer.Audit();Map<String,Object> contextResult=new LinkedHashMap<>();
        try{Integrity.restore(Main.client(),wrong.bytes,wrong.doc,wrong.sig,wrong.expected,Integrity.publicKey(Main.POLICY.resolve("verification.der")),policy(),a,true);throw new AssertionError("unapproved channel accepted");}
        catch(SecurityException e){contextResult.put("rejected",true);contextResult.put("exception",e.toString());contextResult.put("filter",a.data());}
        Map<String,Object> row=Map.of("fixture",fixture,"wrongChannel",contextResult);save("final-regression-checks.json",row);result(row);
    }
    static void boundaryConfirmation()throws Exception {
        Enforcer.install();Enforcer.Policy p=policy();byte[] data=bytes("channel-a");Enforcer.Audit observed=new Enforcer.Audit();Channel c=Enforcer.scoped(null,observed,true,()->Main.client().deSerializeChannel(data));c.shutdown(true);List<Object> rows=new ArrayList<>();
        for(int repeat=1;repeat<=3;repeat++)for(String dimension:List.of("depth","references","array","input"))for(int offset:List.of(-1,0,1)){
            long bound=switch(dimension){case "depth"->observed.maxDepth;case "references"->observed.maxReferences;case "array"->observed.maxArray;default->data.length;};bound+=offset;
            Enforcer.Policy bp=new Enforcer.Policy(p.id(),p.classes(),dimension.equals("depth")?bound:p.maxDepth(),dimension.equals("references")?bound:p.maxReferences(),dimension.equals("array")?bound:p.maxArray(),dimension.equals("input")?bound:p.maxBytes());
            var row=objectAttempt("B2",dimension+"-limit-offset-"+offset,"T6_T9",data,bp,repeat);row.put("dimension",dimension);row.put("offset",offset);row.put("policyLimit",bound);String expected=offset<0?(dimension.equals("input")?"INPUT_SIZE_REJECTED":"NATIVE_FILTER_REJECTED"):"RESTORED";row.put("expectedOutcome",expected);if(!row.get("actualOutcome").equals(expected))throw new AssertionError(row);rows.add(row);
        }save("boundary-confirmation.json",rows);result(Map.of("command","boundary-confirmation","passed",rows.size()));
    }
    public static void main(String[] args)throws Exception {
        switch(args[0]){case "health"->health();case "prepare-normal"->prepareNormal();case "e1"->e1(args[1],args.length>2);case "e2"->e2(args[1]);case "alternatives"->alternatives();case "performance"->performance(args[1],args[2],Integer.parseInt(args[3]),Boolean.parseBoolean(args[4]));case "functional-prepare"->functionalPrepare();case "functional"->functional(args[1],args[2],args[3]);case "regression-checks"->regressionChecks();case "boundary-confirmation"->boundaryConfirmation();default->throw new IllegalArgumentException(args[0]);}
    }
}
