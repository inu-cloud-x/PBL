package main

import (
 "encoding/base64"
 "encoding/json"
 "fmt"
 "io"
 "log"
 "net/http"
 "os"
 "reflect"
 "time"
)

type Review struct { APIVersion string `json:"apiVersion"`; Kind string `json:"kind"`; Request *Request `json:"request,omitempty"`; Response *Response `json:"response,omitempty"` }
type Request struct { UID string `json:"uid"`; Namespace string `json:"namespace"`; Operation string `json:"operation"`; Object map[string]any `json:"object"`; DryRun bool `json:"dryRun"` }
type Response struct { UID string `json:"uid"`; Allowed bool `json:"allowed"`; Status map[string]any `json:"status,omitempty"`; PatchType string `json:"patchType,omitempty"`; Patch string `json:"patch,omitempty"` }
type Policy struct { Namespace string `json:"namespace"`; Image string `json:"image"`; Spec map[string]any `json:"spec"` }
var policy Policy
func clone(m map[string]any) map[string]any { b,_:=json.Marshal(m);var c map[string]any;_ =json.Unmarshal(b,&c);return c }
func deny(uid,reason string)*Response{return &Response{UID:uid,Allowed:false,Status:map[string]any{"message":"ChannelGuard: "+reason,"code":403}}}
func mutate(r *Request)*Response {
 if r.Namespace!=policy.Namespace{return &Response{UID:r.UID,Allowed:true}}
 spec,ok:=r.Object["spec"].(map[string]any);if !ok{return deny(r.UID,"missing pod spec")}
 cs,ok:=spec["containers"].([]any);if !ok||len(cs)!=1{return deny(r.UID,"exactly one approved client container required")}
 c,ok:=cs[0].(map[string]any);if !ok||c["image"]!=policy.Image{return deny(r.UID,"unapproved image")}
 protected:=clone(policy.Spec)
 // Preserve unknown environment entries so validation explicitly rejects JVM override attempts.
 expected:=protected["containers"].([]any)[0].(map[string]any)
 names:=map[string]bool{}
 for _,e:=range expected["env"].([]any){names[e.(map[string]any)["name"].(string)]=true}
 if env,ok:=c["env"].([]any);ok { for _,e:=range env {m,ok:=e.(map[string]any);if ok&&!names[fmt.Sprint(m["name"])] {expected["env"]=append(expected["env"].([]any),e)}} }
 final:=clone(spec)
 for k,v:=range protected {final[k]=v}
 metadata,_:=r.Object["metadata"].(map[string]any);annotations:=map[string]any{}
 if old,ok:=metadata["annotations"].(map[string]any);ok{for k,v:=range old{annotations[k]=v}}
 annotations["channelguard/protected-by"]="channelguard-v1"
 patch,_:=json.Marshal([]any{map[string]any{"op":"replace","path":"/spec","value":final},map[string]any{"op":"add","path":"/metadata/annotations","value":annotations}})
 return &Response{UID:r.UID,Allowed:true,PatchType:"JSONPatch",Patch:base64.StdEncoding.EncodeToString(patch)}
}
func required(actual, expected any)bool {
 switch e:=expected.(type) {
 case map[string]any:
  a,ok:=actual.(map[string]any);if !ok{return false};for k,v:=range e{if !required(a[k],v){return false}};return true
 case []any:
  a,ok:=actual.([]any);if !ok||len(a)!=len(e){return false};for i:=range e{if !required(a[i],e[i]){return false}};return true
 default:return reflect.DeepEqual(actual,expected)
 }
}
func validate(r *Request)*Response {
 if r.Namespace!=policy.Namespace{return &Response{UID:r.UID,Allowed:true}}
 spec,ok:=r.Object["spec"].(map[string]any);if !ok||!required(spec,policy.Spec){return deny(r.UID,"required protection configuration differs from approved policy")}
 // Extra executable/credential sources are forbidden even if required fields still match.
 for _,field:=range []string{"ephemeralContainers","hostNetwork","hostPID","hostIPC","shareProcessNamespace"}{if v,ok:=spec[field];ok&&v!=false{return deny(r.UID,"forbidden pod field "+field)}}
 cs:=spec["containers"].([]any);c:=cs[0].(map[string]any)
 expected:=policy.Spec["containers"].([]any)[0].(map[string]any)
 if len(c["env"].([]any))!=len(expected["env"].([]any)){return deny(r.UID,"unapproved environment override")}
 for _,field:=range []string{"envFrom","lifecycle","volumeDevices"}{if _,ok:=c[field];ok{return deny(r.UID,"forbidden container field "+field)}}
 if s,ok:=c["securityContext"].(map[string]any);ok {
  if s["privileged"]==true{return deny(r.UID,"privileged container")}
  if caps,ok:=s["capabilities"].(map[string]any);ok{if a,ok:=caps["add"].([]any);ok&&len(a)>0{return deny(r.UID,"added capabilities")}}
  if sec,ok:=s["seccompProfile"].(map[string]any);ok&&sec["type"]!="RuntimeDefault"{return deny(r.UID,"seccomp override")}
 }
 return &Response{UID:r.UID,Allowed:true}
}
func handler(mode string)http.HandlerFunc{return func(w http.ResponseWriter,r *http.Request){
 start:=time.Now();var review Review
 if err:=json.NewDecoder(io.LimitReader(r.Body,1048577)).Decode(&review);err!=nil||review.Request==nil{http.Error(w,"invalid admission review",400);return}
 req:=review.Request;var response *Response
 if mode=="mutate"{response=mutate(req)}else{response=validate(req)}
 event:=map[string]any{"uid":req.UID,"mode":mode,"allowed":response.Allowed,"namespace":req.Namespace,"operation":req.Operation,"dryRun":req.DryRun,"handlerMs":float64(time.Since(start).Nanoseconds())/1e6}
 b,_:=json.Marshal(event);log.Print(string(b))
 w.Header().Set("Content-Type","application/json");_ =json.NewEncoder(w).Encode(Review{APIVersion:"admission.k8s.io/v1",Kind:"AdmissionReview",Response:response})
}}
func main(){
 data,err:=os.ReadFile("/policy/policy.json");if err!=nil{log.Fatal(err)}
 if err=json.Unmarshal(data,&policy);err!=nil||policy.Namespace!="channelguard-client"||policy.Image==""||len(policy.Spec)==0{log.Fatal("invalid controller policy")}
 http.HandleFunc("/mutate",handler("mutate"));http.HandleFunc("/validate",handler("validate"));http.HandleFunc("/health",func(w http.ResponseWriter,r *http.Request){w.WriteHeader(200)})
 server:=&http.Server{Addr:":8443",ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:10*time.Second}
 log.Fatal(server.ListenAndServeTLS("/tls/tls.crt","/tls/tls.key"))
}
