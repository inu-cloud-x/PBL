from kube import *
project={'namespaceSelector':{'matchLabels':{'app.kubernetes.io/part-of':OWNER}}}
dns={'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'kube-system'}},'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}
for ns in ['channelguard-fabric','channelguard-client','channelguard-system']:
    apply({'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':'channelguard-project-isolation','namespace':ns},'spec':{'podSelector':{},'policyTypes':['Ingress','Egress'],'ingress':[{'from':[project,{'ipBlock':{'cidr':'172.16.0.104/32'}}]}],'egress':[{'to':[project]},{'to':[dns],'ports':[{'protocol':'UDP','port':53},{'protocol':'TCP','port':53}]}]}},'network-policy-'+ns)
