package lab.channelguard;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import org.junit.*;
import static org.junit.Assert.*;
import com.fasterxml.jackson.databind.*;

public class IntegrityTest {
    byte[] artifact="inert artifact bytes".getBytes();KeyPair keys;Map<String,Object> manifest;JsonNode context;
    @Before public void setup() throws Exception {keys=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();manifest=Integrity.manifest(artifact,"channelguard-client","channel-a",1);context=Integrity.JSON.readTree("{\"application\":\"asset-transfer-client\",\"namespace\":\"channelguard-client\",\"channel\":\"channel-a\",\"organization\":\"Org1MSP\",\"sdkVersion\":\"2.2.26\",\"revision\":1}");}
    byte[] signature(byte[] doc) throws Exception {Signature s=Signature.getInstance("Ed25519");s.initSign(keys.getPrivate());s.update(doc);return s.sign();}
    void rejected(byte[] bytes,byte[] doc,byte[] sig) throws Exception {try{Integrity.verify(bytes,doc,sig,context,keys.getPublic());fail("accepted invalid state");}catch(SecurityException|java.io.IOException expected){}}
    @Test public void returnsTheSameVerifiedArray() throws Exception {byte[] doc=Integrity.canonical(manifest);assertSame(artifact,Integrity.verify(artifact,doc,signature(doc),context,keys.getPublic()));}
    @Test public void rejectsByteTamper() throws Exception {byte[] doc=Integrity.canonical(manifest),bad=artifact.clone();bad[0]^=1;rejected(bad,doc,signature(doc));}
    @Test public void rejectsInvalidSignature() throws Exception {byte[] doc=Integrity.canonical(manifest),sig=signature(doc);sig[0]^=1;rejected(artifact,doc,sig);}
    @Test public void rejectsSignedOtherChannel() throws Exception {manifest.put("channel","channel-b");byte[] doc=Integrity.canonical(manifest);rejected(artifact,doc,signature(doc));}
    @Test public void rejectsSignedOtherRevision() throws Exception {manifest.put("revision",2);byte[] doc=Integrity.canonical(manifest);rejected(artifact,doc,signature(doc));}
    @Test public void rejectsSignedOtherNamespace() throws Exception {manifest.put("namespace","other");byte[] doc=Integrity.canonical(manifest);rejected(artifact,doc,signature(doc));}
    @Test public void rejectsSignedUnknownFields() throws Exception {manifest.put("untrusted","value");byte[] doc=Integrity.canonical(manifest);rejected(artifact,doc,signature(doc));}
    @Test public void rejectsSignedNoncanonicalRepresentation() throws Exception {byte[] doc=Integrity.JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(manifest);rejected(artifact,doc,signature(doc));}
    @Test public void rejectsDuplicateKeysAndTrailingJson() throws Exception {byte[] doc=(new String(Integrity.canonical(manifest)).replace("\"revision\":1","\"revision\":1,\"revision\":1")+" {}").getBytes();rejected(artifact,doc,signature(doc));}
    @Test public void boundsFileBeforeDeserialization() throws Exception {Path f=Files.createTempFile("cg-bound",".dat");try{Files.write(f,new byte[100]);try{Enforcer.boundedRead(f,99);fail("overlimit read accepted");}catch(java.io.IOException expected){}}finally{Files.delete(f);}}
    @Test public void invalidPolicyCannotStart() throws Exception {Path f=Files.createTempFile("cg-policy",".json");try{Files.writeString(f,"{\"id\":\"invalid\",\"classes\":[],\"maxDepth\":0}");try{Enforcer.Policy.load(f);fail("invalid policy accepted");}catch(java.io.IOException expected){}}finally{Files.delete(f);}}
}
