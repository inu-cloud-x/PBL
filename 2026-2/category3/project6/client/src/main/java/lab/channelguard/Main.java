package lab.channelguard;

import java.io.*;
import java.lang.management.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.concurrent.*;
import com.sun.net.httpserver.*;
import com.fasterxml.jackson.databind.*;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.*;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.hyperledger.fabric.sdk.*;
import org.hyperledger.fabric.sdk.security.CryptoSuite;

public final class Main {
    static final ObjectMapper JSON=Integrity.JSON;
    static final Path DATA=Path.of(System.getenv().getOrDefault("CG_DATA","/data"));
    static final Path ART=Path.of(System.getenv().getOrDefault("CG_ARTIFACT_DIR",DATA.resolve("artifacts").toString()));
    static final Path POLICY=Path.of(System.getenv().getOrDefault("CG_POLICY_DIR","/policy"));
    static final Path IDENTITY=Path.of(System.getenv().getOrDefault("CG_IDENTITY_DIR","/identity"));
    static String text(byte[] b){return new String(b,StandardCharsets.UTF_8);}
    static void emit(Object x) throws Exception {System.out.println("CG_RESULT "+JSON.writeValueAsString(x));}
    static void save(Path p,Object x) throws Exception {Files.createDirectories(p.getParent());JSON.writerWithDefaultPrettyPrinter().writeValue(p.toFile(),x);}
    static User user() throws Exception {
        String certificate=Files.readString(IDENTITY.resolve("cert.pem"));
        PrivateKey key;
        try(PEMParser parser=new PEMParser(Files.newBufferedReader(IDENTITY.resolve("key.pem")))) {
            Object o=parser.readObject(); JcaPEMKeyConverter c=new JcaPEMKeyConverter();
            key=o instanceof PEMKeyPair?c.getKeyPair((PEMKeyPair)o).getPrivate():c.getPrivateKey((PrivateKeyInfo)o);
        }
        return new User() {
            public String getName(){return "cg-user";} public Set<String> getRoles(){return Set.of();}
            public String getAccount(){return "cg";} public String getAffiliation(){return "org1";}
            public String getMspId(){return "Org1MSP";}
            public Enrollment getEnrollment(){return new Enrollment(){public PrivateKey getKey(){return key;}public String getCert(){return certificate;}};}
        };
    }
    static HFClient client() throws Exception {HFClient c=HFClient.createNewInstance();c.setCryptoSuite(CryptoSuite.Factory.getCryptoSuite());c.setUserContext(user());return c;}
    static Properties endpoint(String ca,String host,String org) throws Exception {
        Properties p=new Properties();p.put("pemBytes",Files.readAllBytes(IDENTITY.resolve(ca)));p.setProperty("sslProvider","JDK");p.setProperty("negotiationType","TLS");p.setProperty("hostnameOverride",host);p.setProperty("channelguard.organization",org);return p;
    }
    static Channel channel(HFClient c,String name) throws Exception {
        Channel ch=c.newChannel(name);
        for(int i:List.of(1,2))ch.addPeer(c.newPeer("peer"+i,"grpcs://peer"+i+".channelguard-fabric.svc.cluster.local:7051",endpoint("peer"+i+"-ca.pem","peer"+i,"Org"+i+"MSP")),Channel.PeerOptions.createPeerOptions().setPeerRoles(EnumSet.of(Peer.PeerRole.ENDORSING_PEER,Peer.PeerRole.CHAINCODE_QUERY,Peer.PeerRole.LEDGER_QUERY,Peer.PeerRole.EVENT_SOURCE)));
        ch.addOrderer(c.newOrderer("orderer","grpcs://orderer.channelguard-fabric.svc.cluster.local:7050",endpoint("orderer-ca.pem","orderer","OrdererMSP")));
        return ch;
    }
    static Map<String,Object> submit(HFClient c,Channel ch,String function,String...args) throws Exception {
        long start=System.nanoTime();TransactionProposalRequest r=c.newTransactionProposalRequest();r.setChaincodeID(ChaincodeID.newBuilder().setName("basic").build());r.setFcn(function);r.setArgs(args);r.setProposalWaitTime(20000);
        Collection<ProposalResponse> responses=ch.sendTransactionProposal(r,ch.getPeers());
        for(ProposalResponse p:responses)if(p.getStatus()!=ChaincodeResponse.Status.SUCCESS||!p.isVerified())throw new IOException("proposal failed "+p.getMessage());
        BlockEvent.TransactionEvent e=ch.sendTransaction(responses).get(30,TimeUnit.SECONDS);
        if(!e.isValid())throw new IOException("invalid commit "+e.getValidationCode());
        return Map.of("function",function,"channel",ch.getName(),"txid",e.getTransactionID(),"valid",e.isValid(),"latencyMs",(System.nanoTime()-start)/1e6);
    }
    static String query(HFClient c,Channel ch,String id) throws Exception {
        QueryByChaincodeRequest r=c.newQueryProposalRequest();r.setChaincodeID(ChaincodeID.newBuilder().setName("basic").build());r.setFcn("ReadAsset");r.setArgs(id);r.setProposalWaitTime(20000);
        ProposalResponse p=ch.queryByChaincode(r,List.of(ch.getPeers().iterator().next())).iterator().next();
        if(p.getStatus()!=ChaincodeResponse.Status.SUCCESS)throw new IOException("query failed "+p.getMessage());
        return text(p.getChaincodeActionResponsePayload());
    }
    static void generate() throws Exception {
        Files.createDirectories(ART); List<Object> logs=new ArrayList<>();
        for(String name:List.of("channel-a","channel-b")) {
            HFClient c=client();Channel ch=channel(c,name);ch.initialize();
            String id="seed-"+name;
            try{query(c,ch,id);}catch(Exception ignored){logs.add(submit(c,ch,"CreateAsset",id,name,"5","owner-"+name,"100"));}
            logs.add(Map.of("channel",name,"asset",JSON.readTree(query(c,ch,id))));
            Files.write(ART.resolve(name+".ser"),ch.serializeChannel());ch.shutdown(true);
            HFClient rc=client();Channel restored=rc.deSerializeChannel(Files.readAllBytes(ART.resolve(name+".ser")));
            restored.initialize();logs.add(Map.of("restored",name,"asset",JSON.readTree(query(rc,restored,id))));restored.shutdown(true);
        }
        save(DATA.resolve("phase1-transactions.json"),logs);emit(logs);
    }
    public static final class Fixture implements Serializable {private static final long serialVersionUID=1L; public String message="benign data only";public long value=7;}
    static byte[] serial(Object o) throws Exception {ByteArrayOutputStream b=new ByteArrayOutputStream();try(ObjectOutputStream out=new ObjectOutputStream(b)){out.writeObject(o);}return b.toByteArray();}
    static Map<String,Object> attempt(byte[] bytes,Enforcer.Policy p,boolean d1) throws Exception {
        Enforcer.Audit a=new Enforcer.Audit();Map<String,Object> row=new LinkedHashMap<>();
        try {Channel ch=d1?Enforcer.restore(client(),bytes,p,a):client().deSerializeChannel(bytes);row.put("outcome","RESTORED");row.put("channel",ch.getName());ch.shutdown(true);}
        catch(Exception e){row.put("outcome","REJECTED");row.put("exception",e.getClass().getName());row.put("message",String.valueOf(e.getMessage()));}
        row.put("filter",a.data());return row;
    }
    static void profile() throws Exception {
        Enforcer.install();List<Object> profiles=new ArrayList<>();Set<String> classes=new TreeSet<>();
        HFClient variantClient=client();Channel variant=channel(variantClient,"channel-a");
        Peer second=variant.getPeers().stream().filter(x->x.getName().equals("peer2")).findFirst().orElseThrow();variant.removePeer(second);variant.initialize();query(variantClient,variant,"seed-channel-a");Files.write(ART.resolve("channel-a-single-peer.ser"),variant.serializeChannel());variant.shutdown(true);
        for(String name:List.of("channel-a","channel-b","channel-a-single-peer")) {
            Enforcer.Audit a=new Enforcer.Audit();byte[] bytes=Files.readAllBytes(ART.resolve(name+".ser"));
            Channel ch=Enforcer.scoped(null,a,true,()->client().deSerializeChannel(bytes));classes.addAll(a.classes);ch.shutdown(true);
            profiles.add(Map.of("channel",name,"inputBytes",bytes.length,"filter",a.data()));
        }
        save(DATA.resolve("profile.json"),profiles);
        save(DATA.resolve("policy-candidate.json"),Map.of("id","candidate-requires-review","classes",classes,"maxDepth",64,"maxReferences",10000,"maxArray",65536,"maxBytes",1048576));
        emit(profiles);
    }
    static void e1(String selected) throws Exception {
        Enforcer.install();Enforcer.Policy p=Enforcer.Policy.load(POLICY.resolve("d1.json"));List<Object> rows=new ArrayList<>();
        Map<String,byte[]> inputs=new LinkedHashMap<>();for(String ch:List.of("channel-a","channel-b"))inputs.put(ch,Files.readAllBytes(ART.resolve(ch+".ser")));inputs.put("benign-fixture",serial(new Fixture()));inputs.put("corrupt",new byte[]{1,2,3,4});
        for(String config:List.of(selected))for(var input:inputs.entrySet()) {Map<String,Object> r=new LinkedHashMap<>(attempt(input.getValue(),p,config.equals("B2")));r.put("configuration",config);r.put("input",input.getKey());rows.add(r);}
        // Benign graph bounds use approved collection classes with explicit low test limits.
        Object deep="leaf";for(int i=0;i<20;i++)deep=new LinkedList<>(List.of(deep));
        Map<String,Object> bounds=new LinkedHashMap<>();
        bounds.put("depth",attempt(serial(deep),new Enforcer.Policy(p.id(),p.classes(),8,p.maxReferences(),p.maxArray(),p.maxBytes()),true));
        bounds.put("array",attempt(serial(new byte[4096]),new Enforcer.Policy(p.id(),p.classes(),p.maxDepth(),p.maxReferences(),128,p.maxBytes()),true));
        LinkedList<Object> refs=new LinkedList<>();Object same=new LinkedList<>();for(int i=0;i<100;i++)refs.add(same);
        bounds.put("references",attempt(serial(refs),new Enforcer.Policy(p.id(),p.classes(),p.maxDepth(),20,p.maxArray(),p.maxBytes()),true));
        bounds.put("input-size",attempt(new byte[(int)p.maxBytes()+1],p,true));
        for(var r:rows){Map<?,?> m=(Map<?,?>)r;if(m.get("input").toString().startsWith("channel-")&&!m.get("outcome").equals("RESTORED"))throw new AssertionError(m);}
        Map<String,Object> fixture=attempt(serial(new Fixture()),p,true);
        if(!fixture.get("outcome").equals("REJECTED")||((Number)((Map<?,?>)fixture.get("filter")).get("rejects")).longValue()==0)throw new AssertionError("D1 fixture not rejected by filter");
        Enforcer.Audit observer=new Enforcer.Audit();String observedException="";
        try{Enforcer.scoped(null,observer,true,()->client().deSerializeChannel(serial(new Fixture())));}catch(Exception e){observedException=e.getClass().getName();}
        save(DATA.resolve("e1-"+selected+".json"),Map.of("rows",rows,"bounds",bounds,"baselineObserver",observer.data(),"baselineObserverException",observedException,"scope","benign policy enforcement; no RCE test"));emit(rows);
    }
    static void keys(Path dir) throws Exception {Files.createDirectories(dir);KeyPair p=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();Files.write(dir.resolve("signing.pk8"),p.getPrivate().getEncoded());Files.setPosixFilePermissions(dir.resolve("signing.pk8"),java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));Files.write(dir.resolve("verification.der"),p.getPublic().getEncoded());}
    static JsonNode context() throws Exception {return JSON.readTree(Enforcer.boundedRead(POLICY.resolve("context.json"),8192));}
    static Channel restore(HFClient c,String config,String name,Enforcer.Audit a) throws Exception {
        Enforcer.Policy p=Enforcer.Policy.load(POLICY.resolve("d1.json"));byte[] bytes=Enforcer.boundedRead(ART.resolve(name+".ser"),p.maxBytes());
        boolean d1=Set.of("B2","B4","B5").contains(config),d2=Set.of("B3","B4","B5").contains(config);
        if(d2)return Integrity.restore(c,bytes,Enforcer.boundedRead(ART.resolve(name+".json"),8192),Enforcer.boundedRead(ART.resolve(name+".sig"),64),context(),Integrity.publicKey(POLICY.resolve("verification.der")),p,a,d1);
        return d1?Enforcer.restore(c,bytes,p,a):c.deSerializeChannel(bytes);
    }
    static void e2() throws Exception {
        Enforcer.install();List<Object> rows=new ArrayList<>();JsonNode expected=context();PublicKey key=Integrity.publicKey(POLICY.resolve("verification.der"));Enforcer.Policy policy=Enforcer.Policy.load(POLICY.resolve("d1.json"));
        for(String config:List.of("B0","B2","B3","B4"))for(String test:List.of("approved-a","wrong-channel-b","tampered","invalid-signature","revision","application","namespace","signed-name-mismatch","noncanonical","extra-field")) {
            String name=test.equals("wrong-channel-b")?"channel-b":"channel-a";
            if(test.equals("signed-name-mismatch"))name="name-mismatch";
            byte[] bytes=Files.readAllBytes(ART.resolve(name+".ser")),doc=Files.readAllBytes(ART.resolve(name+".json")),sig=Files.readAllBytes(ART.resolve(name+".sig"));
            if(test.equals("tampered")){byte[] needle="channel-a".getBytes(StandardCharsets.US_ASCII);int at=-1;outer:for(int j=0;j<=bytes.length-needle.length;j++){for(int k=0;k<needle.length;k++)if(bytes[j+k]!=needle[k])continue outer;at=j;break;}if(at<0)throw new AssertionError("missing serialized channel name");bytes[at+needle.length-1]='b';}
            if(test.equals("invalid-signature"))sig[0]^=1;
            if(Set.of("revision","application","namespace").contains(test)){doc=Files.readAllBytes(ART.resolve(test+".json"));sig=Files.readAllBytes(ART.resolve(test+".sig"));}
            if(test.equals("noncanonical"))doc=JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(JSON.readTree(doc));
            if(test.equals("extra-field")){var n=(com.fasterxml.jackson.databind.node.ObjectNode)JSON.readTree(doc);n.put("extra","field");doc=JSON.writeValueAsBytes(n);}
            Map<String,Object> row=new LinkedHashMap<>();row.put("configuration",config);row.put("test",test);Enforcer.Audit a=new Enforcer.Audit();
            try {
                HFClient c=client();boolean d1=Set.of("B2","B4").contains(config),d2=Set.of("B3","B4").contains(config);
                Channel ch=d2?Integrity.restore(c,bytes,doc,sig,expected,key,policy,a,d1):d1?Enforcer.restore(c,bytes,policy,a):c.deSerializeChannel(bytes);
                row.put("outcome","RESTORED");row.put("channel",ch.getName());
                ch.initialize();row.put("ledger",JSON.readTree(query(c,ch,"seed-"+ch.getName())));
                ch.shutdown(true);
            }catch(Exception e){row.put("outcome","REJECTED");row.put("exception",e.getClass().getName());row.put("message",String.valueOf(e.getMessage()));}
            row.put("filterCalls",a.calls);rows.add(row);
            if(Set.of("B3","B4").contains(config)&&!test.equals("approved-a")&&!row.get("outcome").equals("REJECTED"))throw new AssertionError(row);
            if(test.equals("approved-a")&&!row.get("outcome").equals("RESTORED"))throw new AssertionError(row);
        }
        save(DATA.resolve("e2.json"),rows);emit(rows);
    }
    static Map<String,Object> benchmark(String config,int repeat) throws Exception {
        Enforcer.install();ArrayList<Double> restoration=new ArrayList<>(),signature=new ArrayList<>(),signatureOnly=new ArrayList<>(),filterTime=new ArrayList<>(),tx=new ArrayList<>(),queries=new ArrayList<>();long calls=0;
        for(int i=-5;i<30;i++) {
            HFClient c=client();Enforcer.Audit a=new Enforcer.Audit();long t=System.nanoTime();Channel ch=restore(c,config,"channel-a",a);double elapsed=(System.nanoTime()-t)/1e6;ch.shutdown(true);if(i>=0){restoration.add(elapsed);calls+=a.calls;filterTime.add(a.filterNanos/1e6);}
        }
        byte[] bytes=Files.readAllBytes(ART.resolve("channel-a.ser")),doc=Files.readAllBytes(ART.resolve("channel-a.json")),sig=Files.readAllBytes(ART.resolve("channel-a.sig"));PublicKey key=Integrity.publicKey(POLICY.resolve("verification.der"));JsonNode ctx=context();
        for(int i=-5;i<30;i++){long t=System.nanoTime();Integrity.verify(bytes,doc,sig,ctx,key);if(i>=0)signature.add((System.nanoTime()-t)/1e6);Signature verifier=Signature.getInstance("Ed25519");verifier.initVerify(key);verifier.update(doc);t=System.nanoTime();if(!verifier.verify(sig))throw new AssertionError("invalid benchmark signature");if(i>=0)signatureOnly.add((System.nanoTime()-t)/1e6);}
        HFClient c=client();Channel ch=restore(c,config,"channel-a",new Enforcer.Audit());ch.initialize();
        String id="bench-"+config+"-"+repeat+"-"+System.currentTimeMillis();submit(c,ch,"CreateAsset",id,"blue","5","alice","100");
        for(int i=0;i<3;i++)query(c,ch,id);
        com.sun.management.OperatingSystemMXBean os=(com.sun.management.OperatingSystemMXBean)ManagementFactory.getOperatingSystemMXBean();long cpu=os.getProcessCpuTime(),wall=System.nanoTime();
        for(int i=0;i<20;i++){var result=submit(c,ch,"TransferAsset",id,i%2==0?"bob":"alice");tx.add(((Number)result.get("latencyMs")).doubleValue());long q=System.nanoTime();query(c,ch,id);queries.add((System.nanoTime()-q)/1e6);}
        double sec=(System.nanoTime()-wall)/1e9,cpuSec=(os.getProcessCpuTime()-cpu)/1e9;
        Map<String,Object> row=new LinkedHashMap<>();row.put("configuration",config);row.put("repeat",repeat);row.put("restoreMs",restoration);row.put("signatureVerifyMs",signature);row.put("txMs",tx);row.put("queryMs",queries);row.put("txCount",tx.size());row.put("workloadSeconds",sec);row.put("tps",tx.size()/sec);row.put("cpuSeconds",cpuSec);row.put("cpuCores",cpuSec/sec);row.put("heapUsedBytes",ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed());row.put("filterCalls",calls);row.put("finalAsset",JSON.readTree(query(c,ch,id)));
        try{row.put("cgroupMemoryCurrent",Files.readString(Path.of("/sys/fs/cgroup/memory.current")).trim());row.put("cgroupCpuStat",Files.readString(Path.of("/sys/fs/cgroup/cpu.stat")));}catch(IOException ignored){}
        row.put("manifestVerifyMs",signature);row.put("signatureOnlyMs",signatureOnly);row.put("filterCallbackMs",filterTime);
        ch.shutdown(true);save(DATA.resolve("bench-"+config+"-"+repeat+".json"),row);emit(row);return row;
    }
    static void smoke(String config) throws Exception {
        Enforcer.install();List<Object> results=new ArrayList<>();
        for(String name:config.equals("B0")?List.of("channel-a","channel-b"):List.of("channel-a")) {
            HFClient c=client();Enforcer.Audit a=new Enforcer.Audit();Channel ch=config.equals("B0")?c.deSerializeChannel(Files.readAllBytes(ART.resolve(name+".ser"))):restore(c,config,name,a);ch.initialize();
            String id="smoke-"+UUID.randomUUID();results.add(submit(c,ch,"CreateAsset",id,"blue","1","alice","10"));results.add(submit(c,ch,"UpdateAsset",id,"red","2","alice","20"));results.add(submit(c,ch,"TransferAsset",id,"bob"));
            JsonNode asset=JSON.readTree(query(c,ch,id));if(!asset.path("Owner").asText().equals("bob")||asset.path("Size").asInt()!=2)throw new AssertionError("incorrect transaction semantics");
            String other=name.equals("channel-a")?"channel-b":"channel-a";boolean isolated=false;try{query(c,ch,"seed-"+other);}catch(IOException e){isolated=true;}if(!isolated)throw new AssertionError("ledger isolation failed");
            results.add(Map.of("configuration",config,"channel",name,"asset",asset,"otherChannelSeedAbsent",isolated,"filter",a.data()));ch.shutdown(true);
        }
        save(DATA.resolve("smoke-"+config+".json"),results);emit(results);
    }
    static void serve(String config) throws Exception {
        long start=System.nanoTime();boolean d1=Set.of("B2","B4","B5").contains(config),d2=Set.of("B3","B4","B5").contains(config);Enforcer.install();Enforcer.Policy p=Enforcer.Policy.load(POLICY.resolve("d1.json"));HFClient c=client();Enforcer.Audit audit=new Enforcer.Audit();
        if(d1&&!"true".equals(System.getenv("CG_D1"))||d2&&!"true".equals(System.getenv("CG_D2")))throw new IllegalStateException("required runtime protection absent");
        if(d2&&!context().path("namespace").asText().equals(System.getenv("POD_NAMESPACE")))throw new SecurityException("pod namespace mismatch");
        Channel ch=restore(c,config,"channel-a",audit);if(d1&&audit.calls==0)throw new SecurityException("no SDK filter invocation");
        ch.initialize();String ledger=query(c,ch,"seed-channel-a");
        Map<String,Object> startup=Map.of("event",d1&&d2?"PROTECTED_READY":"BASELINE_READY","d1",d1,"d2",d2,"policy",d1?p.id():"none","filterCalls",audit.calls,"channel",ch.getName(),"ledger",JSON.readTree(ledger),"startupMs",(System.nanoTime()-start)/1e6);
        emit(startup); // service socket is created only after all security checks and a real ledger query.
        HttpServer server=HttpServer.create(new InetSocketAddress(8080),0);
        server.createContext("/ready",ex->reply(ex,200,startup));
        server.createContext("/asset",ex->{try{reply(ex,200,JSON.readTree(query(c,ch,"seed-channel-a")));}catch(Exception e){reply(ex,503,Map.of("error",e.toString()));}});
        server.createContext("/transaction",ex->{try{String id="lifecycle-"+UUID.randomUUID();Map<String,Object> r=submit(c,ch,"CreateAsset",id,"green","1","alice","10");submit(c,ch,"UpdateAsset",id,"red","2","alice","20");submit(c,ch,"TransferAsset",id,"bob");reply(ex,200,Map.of("create",r,"asset",JSON.readTree(query(c,ch,id))));}catch(Exception e){reply(ex,503,Map.of("error",e.toString()));}});
        server.createContext("/benchmark",ex->{try{String q=ex.getRequestURI().getQuery();int repeat=Integer.parseInt(q.substring(q.indexOf('=')+1));reply(ex,200,benchmark(config,repeat));}catch(Exception e){reply(ex,503,Map.of("error",e.toString()));}});
        server.setExecutor(Executors.newFixedThreadPool(2));server.start();
    }
    static void reply(HttpExchange e,int status,Object obj) throws IOException {byte[] b=JSON.writeValueAsBytes(obj);e.getResponseHeaders().set("Content-Type","application/json");e.sendResponseHeaders(status,b.length);try(OutputStream out=e.getResponseBody()){out.write(b);}}
    public static void main(String[] args) throws Exception {
        switch(args[0]) {
            case "generate"->generate();case "profile"->profile();case "e1"->e1(args[1]);case "e2"->e2();case "serve"->serve("B5");case "serve-baseline"->serve("B0");case "serve-mode"->serve(args[1]);case "benchmark"->benchmark(args[1],Integer.parseInt(args[2]));case "smoke"->smoke(args[1]);
            case "keys"->keys(Path.of(args[1]));
            case "sign"->Integrity.sign(Path.of(args[1]),Path.of(args[2]),Path.of(args[3]),Path.of(args[4]),args[5],args[6],Long.parseLong(args[7]));
            default->throw new IllegalArgumentException("unknown command");
        }
    }
}
