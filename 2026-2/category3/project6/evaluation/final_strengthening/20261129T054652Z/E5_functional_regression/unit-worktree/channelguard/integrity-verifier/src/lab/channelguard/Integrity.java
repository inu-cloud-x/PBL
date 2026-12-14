package lab.channelguard;

import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.*;
import org.hyperledger.fabric.sdk.*;

/** Static approval prototype. The signing key is never needed by a runtime client. */
public final class Integrity {
    public static final ObjectMapper JSON=new ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final Set<String> FIELDS=Set.of("schemaVersion","application","namespace","channel","organization","sdkVersion","revision","artifactHash");
    public static Map<String,Object> manifest(byte[] artifact,String namespace,String channel,long revision) throws Exception {
        return new TreeMap<>(Map.of("schemaVersion",1,"application","asset-transfer-client","namespace",namespace,"channel",channel,"organization","Org1MSP","sdkVersion","2.2.26","revision",revision,"artifactHash",hex(MessageDigest.getInstance("SHA-256").digest(artifact))));
    }
    public static String hex(byte[] bytes) {return HexFormat.of().formatHex(bytes);}
    public static byte[] canonical(Map<String,Object> m) throws IOException { return JSON.writeValueAsBytes(new TreeMap<>(m)); }
    public static void sign(Path artifact,Path manifest,Path signature,Path privateKey,String ns,String channel,long revision) throws Exception {
        byte[] bytes=Enforcer.boundedRead(artifact,1048576);
        byte[] doc=canonical(manifest(bytes,ns,channel,revision));
        Signature signer=Signature.getInstance("Ed25519");signer.initSign(KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(privateKey))));signer.update(doc);
        Files.write(manifest,doc);Files.write(signature,signer.sign());
    }
    public static byte[] verify(byte[] bytes,byte[] doc,byte[] sig,JsonNode expected,PublicKey publicKey) throws Exception {
        if(doc.length>8192||sig.length!=64)throw new SecurityException("manifest/signature bounds");
        JsonNode n=JSON.readTree(doc);
        Set<String> actual=new HashSet<>();n.fieldNames().forEachRemaining(actual::add);
        if(!n.isObject()||!actual.equals(FIELDS))throw new SecurityException("manifest schema fields");
        if(!n.path("schemaVersion").isIntegralNumber()||n.path("schemaVersion").asInt()!=1||!n.path("revision").isIntegralNumber()||!n.path("revision").canConvertToLong()||n.path("revision").asLong()<1)throw new SecurityException("manifest schema version/revision");
        for(String field:FIELDS)if(!Set.of("schemaVersion","revision").contains(field)&&(!n.path(field).isTextual()||!n.path(field).asText().matches("[A-Za-z0-9._-]{1,128}")))throw new SecurityException("manifest scalar "+field);
        Map<String,Object> typed=JSON.convertValue(n,new com.fasterxml.jackson.core.type.TypeReference<Map<String,Object>>(){});
        if(!MessageDigest.isEqual(doc,canonical(typed)))throw new SecurityException("noncanonical manifest");
        Signature verifier=Signature.getInstance("Ed25519");verifier.initVerify(publicKey);verifier.update(doc);
        try{if(!verifier.verify(sig))throw new SecurityException("invalid signature");}
        catch(SignatureException e){throw new SecurityException("invalid signature",e);}
        String hash=hex(MessageDigest.getInstance("SHA-256").digest(bytes));
        if(!hash.equals(n.path("artifactHash").asText()))throw new SecurityException("artifact hash mismatch");
        for(String field:List.of("application","namespace","channel","organization","sdkVersion","revision")) {
            if(!expected.has(field)||!expected.get(field).equals(n.get(field)))throw new SecurityException("unapproved "+field);
        }
        return bytes; // same in-memory object; never reread a verified file.
    }
    public static PublicKey publicKey(Path path) throws Exception {return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Enforcer.boundedRead(path,4096)));}
    public static Channel restore(HFClient client,byte[] bytes,byte[] doc,byte[] sig,JsonNode expected,PublicKey key,Enforcer.Policy policy,Enforcer.Audit audit,boolean d1) throws Exception {
        byte[] verified=verify(bytes,doc,sig,expected,key);
        Channel channel=d1?Enforcer.restore(client,verified,policy,audit):client.deSerializeChannel(verified);
        if(!channel.getName().equals(expected.path("channel").asText())) {channel.shutdown(true);throw new SecurityException("restored channel identifier mismatch");}
        for(Peer peer:channel.getPeers())if(!peer.getProperties().getProperty("channelguard.organization","").equals(expected.path("organization").asText())&&!peer.getProperties().getProperty("channelguard.organization","").equals("Org2MSP")){channel.shutdown(true);throw new SecurityException("unexpected peer organization");}
        return channel;
    }
}
