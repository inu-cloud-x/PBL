package lab.channelguard;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.Callable;
import com.fasterxml.jackson.databind.*;
import org.hyperledger.fabric.sdk.*;

/** JEP 415 factory adds an immutable filter to SDK-created streams in this scope. */
public final class Enforcer {
    private static final ThreadLocal<Scope> ACTIVE = new ThreadLocal<>();
    private static boolean installed;
    public record Policy(String id, Set<String> classes, long maxDepth, long maxReferences, long maxArray, long maxBytes) {
        public static Policy load(Path path) throws IOException {
            JsonNode n = new ObjectMapper().readTree(path.toFile());
            Set<String> classes = new TreeSet<>();
            if (!n.path("classes").isArray()) throw new IOException("missing explicit classes");
            n.path("classes").forEach(x -> classes.add(x.asText()));
            Policy p = new Policy(n.path("id").asText(), Set.copyOf(classes), n.path("maxDepth").asLong(), n.path("maxReferences").asLong(), n.path("maxArray").asLong(), n.path("maxBytes").asLong());
            if(p.id.isBlank() || p.classes.isEmpty() || p.maxDepth<=0 || p.maxReferences<=0 || p.maxArray<=0 || p.maxBytes<=0) throw new IOException("invalid D1 policy");
            if(p.classes.stream().anyMatch(x -> x.contains("*"))) throw new IOException("wildcards forbidden");
            return p;
        }
    }
    public static final class Audit {
        public long calls, rejects, maxDepth, maxReferences, maxArray, maxBytes, filterNanos;
        public final Set<String> classes = new TreeSet<>();
        public final List<Map<String,Object>> decisions = new ArrayList<>();
        void record(ObjectInputFilter.FilterInfo f, String reason) {
            calls++; maxDepth=Math.max(maxDepth,f.depth());maxReferences=Math.max(maxReferences,f.references());maxArray=Math.max(maxArray,f.arrayLength());maxBytes=Math.max(maxBytes,f.streamBytes());
            if(f.serialClass()!=null)classes.add(f.serialClass().getName());
            if(reason!=null) { rejects++; decisions.add(Map.of("decision","REJECTED","reason",reason,"class",f.serialClass()==null?"<reference>":f.serialClass().getName(),"depth",f.depth(),"references",f.references(),"array",f.arrayLength(),"streamBytes",f.streamBytes())); }
        }
        public Map<String,Object> data() { return Map.of("calls",calls,"rejects",rejects,"classes",classes,"maxDepth",maxDepth,"maxReferences",maxReferences,"maxArray",maxArray,"maxStreamBytes",maxBytes,"decisions",decisions,"filterCallbackMs",filterNanos/1e6); }
    }
    private record Scope(Policy policy, Audit audit, boolean profile) {
        ObjectInputFilter.Status check(ObjectInputFilter.FilterInfo f) {
            long start=System.nanoTime();
            String reason=null;
            if(!profile) {
                if(f.depth()>policy.maxDepth)reason="depth";
                else if(f.references()>policy.maxReferences)reason="references";
                else if(f.arrayLength()>policy.maxArray)reason="array";
                else if(f.streamBytes()>policy.maxBytes)reason="bytes";
                else if(f.serialClass()!=null&&!policy.classes.contains(f.serialClass().getName()))reason="class";
            }
            audit.record(f,reason);
            audit.filterNanos+=System.nanoTime()-start;
            return reason!=null?ObjectInputFilter.Status.REJECTED:f.serialClass()!=null?ObjectInputFilter.Status.ALLOWED:ObjectInputFilter.Status.UNDECIDED;
        }
    }
    private static ObjectInputFilter merge(ObjectInputFilter a,ObjectInputFilter b) {return a==null?b:b==null?a:ObjectInputFilter.merge(a,b);}
    public static synchronized void install() {
        if(installed)return;
        ObjectInputFilter.Config.setSerialFilterFactory((current,requested)-> {
            ObjectInputFilter base=merge(current,requested);
            Scope scope=ACTIVE.get();
            return scope==null?base:merge(base,scope::check);
        });
        installed=true;
    }
    public static <T>T scoped(Policy policy, Audit audit, boolean profile, Callable<T> action) throws Exception {
        if(!installed)throw new IllegalStateException("D1 not initialized");
        if(ACTIVE.get()!=null)throw new IllegalStateException("nested restoration forbidden");
        ACTIVE.set(new Scope(policy,audit,profile));
        try{return action.call();}finally{ACTIVE.remove();}
    }
    public static Channel restore(HFClient client,byte[] bytes,Policy policy,Audit audit) throws Exception {
        if(bytes.length>policy.maxBytes)throw new IOException("D1 input size limit");
        return scoped(policy,audit,false,()->client.deSerializeChannel(bytes));
    }
    public static byte[] boundedRead(Path path,long limit) throws IOException {
        if(limit<=0 || limit>Integer.MAX_VALUE-1)throw new IOException("invalid input limit");
        try(InputStream in=Files.newInputStream(path)) {
            byte[] bytes=in.readNBytes((int)limit+1);
            if(bytes.length>limit)throw new IOException("input exceeds limit");
            return bytes;
        }
    }
}
