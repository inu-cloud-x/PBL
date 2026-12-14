package main
import (
 "log"
 "os"
 "github.com/hyperledger/fabric-chaincode-go/v2/shim"
 "github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
 "lab.channelguard/asset-transfer/chaincode"
)
func main() {
 cc, err := contractapi.NewChaincode(&chaincode.SmartContract{})
 if err != nil { log.Fatal(err) }
 server := &shim.ChaincodeServer{CCID:os.Getenv("CHAINCODE_ID"), Address:"0.0.0.0:9999", CC:cc, TLSProps:shim.TLSProperties{Disabled:true}}
 if err := server.Start(); err != nil {log.Fatal(err)}
}
