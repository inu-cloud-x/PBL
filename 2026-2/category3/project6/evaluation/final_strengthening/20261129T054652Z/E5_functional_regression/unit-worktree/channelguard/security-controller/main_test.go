package main
import("encoding/base64";"encoding/json";"testing")
func initPolicy(){
 policy=Policy{Namespace:"channelguard-client",Image:"approved@sha256:test",Spec:map[string]any{"containers":[]any{map[string]any{"image":"approved@sha256:test","env":[]any{map[string]any{"name":"CG_D1","value":"true"}},"securityContext":map[string]any{"allowPrivilegeEscalation":false}}},"volumes":[]any{},"automountServiceAccountToken":false}}
}
func req(spec map[string]any)*Request{return &Request{UID:"u",Namespace:"channelguard-client",Object:map[string]any{"metadata":map[string]any{},"spec":spec}}}
func patched(r *Response)map[string]any{b,_:=base64.StdEncoding.DecodeString(r.Patch);var p []map[string]any;_ =json.Unmarshal(b,&p);return p[0]["value"].(map[string]any)}
func TestRepairIsStableAndLabelIndependent(t *testing.T){initPolicy();r:=req(map[string]any{"containers":[]any{map[string]any{"name":"client","image":policy.Image}}});a:=mutate(r);if !a.Allowed{t.Fatal(a)};s:=patched(a);if !validate(req(s)).Allowed{t.Fatal("repaired configuration rejected")};b:=mutate(req(s));if string(mustJSON(s))!=string(mustJSON(patched(b))){t.Fatal("repeated injection changed spec")}}
func mustJSON(x any)[]byte{b,_:=json.Marshal(x);return b}
func TestImageAndSidecarCannotBypass(t *testing.T){initPolicy();if mutate(req(map[string]any{"containers":[]any{map[string]any{"image":"wrong"}}})).Allowed{t.Fatal("wrong image allowed")};if mutate(req(map[string]any{"containers":[]any{map[string]any{"image":policy.Image},map[string]any{"image":policy.Image}}})).Allowed{t.Fatal("sidecar allowed")}}
func TestJvmOverrideSurvivesToValidationAndRejects(t *testing.T){initPolicy();r:=req(map[string]any{"containers":[]any{map[string]any{"image":policy.Image,"env":[]any{map[string]any{"name":"JAVA_TOOL_OPTIONS","value":"-Dunsafe=true"}}}}});a:=mutate(r);if !a.Allowed||validate(req(patched(a))).Allowed{t.Fatal("unsafe JVM override not rejected by validation")}}
func TestNamespaceOutageScope(t *testing.T){initPolicy();r:=&Request{UID:"u",Namespace:"outside"};if !mutate(r).Allowed||!validate(r).Allowed{t.Fatal("outside namespace affected")}}
func TestHostNetworkRejectedAfterMutation(t *testing.T){initPolicy();r:=req(map[string]any{"hostNetwork":true,"containers":[]any{map[string]any{"image":policy.Image}}});if validate(req(patched(mutate(r)))).Allowed{t.Fatal("host network allowed")}}
