import copy
import time
from . import split142_train as c


class TorchBackend:
    def __init__(self, kind, features, *, builder):
        import numpy as np
        import torch
        self.np, self.torch = np, torch
        self.name, self.features = kind, features
        self.stage, self.restored = 0, False
        self.fit_seconds, self.predict_seconds = 0.0, 0.0
        self.snapshots = []
        torch.set_num_threads(8)
        torch.manual_seed(c.MODEL_SEED)
        torch.backends.cuda.matmul.allow_tf32 = False
        torch.backends.cudnn.allow_tf32 = False
        torch.backends.cudnn.benchmark = False
        self.model = builder(kind, features).float().to('cpu')
        self.optimizer = torch.optim.AdamW(self.model.parameters(), lr=0.001,
                                          weight_decay=0.01, betas=(0.9, 0.999), eps=1e-8)
        self.loss = torch.nn.BCEWithLogitsLoss()

    def array(self, values):
        c.need(values and len(values) * 5 * self.features * 4 <= 134217728, 'dense array size bound')
        c.need(all(len(sample) == 5 and all(len(row) == self.features for row in sample)
                   for sample in values), 'K5 feature shape')
        return self.np.asarray(values, dtype=self.np.float32)

    def fit_next(self, cohort):
        c.need(not self.restored and self.stage < 50, 'no refit after selection')
        cohort.validate()
        start = time.monotonic()
        stage = self.stage + 1
        torch = self.torch
        self.model.train()
        x = torch.as_tensor(self.array(cohort.values), device='cpu')
        y = torch.as_tensor(self.np.asarray(cohort.labels, dtype=self.np.int32), device='cpu', dtype=torch.float32)
        order = self.np.random.default_rng(c.MODEL_SEED + stage).permutation(len(x))
        for offset in range(0, len(order), 32):
            indices = torch.as_tensor(order[offset:offset + 32], device='cpu')
            self.optimizer.zero_grad(set_to_none=True)
            loss = self.loss(self.model(x[indices]), y[indices])
            loss.backward()
            self.optimizer.step()
        self.stage = stage
        self.fit_seconds += time.monotonic() - start
        return stage

    def predict(self, values):
        c.need(self.stage > 0, 'complete fit epoch required')
        start = time.monotonic()
        torch = self.torch
        self.model.eval()
        with torch.no_grad():
            tensor = torch.as_tensor(self.array(values), device='cpu')
            logits = torch.cat([self.model(chunk) for chunk in tensor.split(32)])
            result = tuple(torch.sigmoid(logits).cpu().tolist())
        self.predict_seconds += time.monotonic() - start
        return result

    def snapshot(self):
        c.need(self.stage > 0 and not self.restored, 'fresh snapshot required')
        snapshot = (self.stage, copy.deepcopy(self.model.state_dict()))
        self.snapshots.append(snapshot)
        return snapshot

    def restore(self, snapshot):
        c.need(not self.restored and any(snapshot is item for item in self.snapshots), 'own fresh snapshot only')
        self.model.load_state_dict(snapshot[1], strict=True)
        self.model.eval()
        self.stage, self.restored = snapshot[0], True
        self.snapshots.clear()



PARAMETERS = dict(TinyEventMLP={47:393,36:305}, TinyDSCNN={47:581,36:449},
                  TinyCausalTCN={47:793,36:705}, TinyGRU={47:1377,36:1113})

def build(model, width):
    from torch import nn
    from torch.nn import functional
    result=construct(nn,functional,model,width)
    c.need(sum(v.numel() for v in result.parameters() if v.requires_grad)==PARAMETERS[model][width],
           "exact parameter count")
    return result


class TinyBackend(TorchBackend):
    def __init__(self, model, width, guard):
        self.guard=guard
        super().__init__(model,width,builder=build)

    def array(self, values):
        k=1 if c.MODEL_TASK[self.name]=="event" else 5
        c.need(values and len(values)*k*self.features*4<=134217728,"dense byte bound")
        c.need(all(len(ex)==k and all(len(row)==self.features for row in ex) for ex in values),"input shape")
        return self.np.asarray([v[0] for v in values] if k==1 else values,dtype=self.np.float32)

    def fit_next(self, cohort):
        self.guard("fit_native",self.stage+1)
        return super().fit_next(cohort)



def construct(nn, F, kind, features):
    c.need(kind in PARAMETERS and features in (47,36), 'exact Tiny configuration')
    class Model(nn.Module):
        def __init__(self):
            super().__init__()
            if kind == 'TinyEventMLP':
                self.first=nn.Linear(features,8);self.head=nn.Linear(8,1)
            elif kind == 'TinyDSCNN':
                self.depth=nn.Conv1d(features,features,3,padding=1,groups=features,bias=True)
                self.point=nn.Conv1d(features,8,1,bias=True);self.head=nn.Linear(8,1)
            elif kind == 'TinyCausalTCN':
                self.point=nn.Conv1d(features,8,1,bias=True)
                self.conv1=nn.Conv1d(8,8,3,padding=0,bias=True)
                self.conv2=nn.Conv1d(8,8,3,padding=0,bias=True);self.head=nn.Linear(8,1)
            else:
                self.gru=nn.GRU(features,8,num_layers=1,bias=True,batch_first=True,dropout=0.,bidirectional=False)
                self.head=nn.Linear(8,1)
        def forward(self,x):
            if kind == 'TinyEventMLP':
                c.need(x.ndim==2 and x.shape[1]==features,'individual event NxF only')
                return self.head(F.relu(self.first(x))).squeeze(-1)
            c.need(x.ndim==3 and tuple(x.shape[1:])==(5,features),'unchanged canonical K5')
            if kind == 'TinyDSCNN':
                y=F.relu(self.point(self.depth(x.transpose(1,2))))
                return self.head(y.max(dim=2).values).squeeze(-1)
            if kind == 'TinyCausalTCN':
                y=self.point(x.transpose(1,2))
                y=F.relu(self.conv1(F.pad(y,(2,0))))
                y=F.relu(self.conv2(F.pad(y,(2,0))))
                return self.head(y[:,:,-1]).squeeze(-1)
            y,_=self.gru(x)
            return self.head(y[:,-1,:]).squeeze(-1)
    return Model()
