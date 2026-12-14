import ast
import io
import json
import math
import pickle
from hashlib import sha256
from . import legacy_core as c

def definitions(bundle_bytes, bundle_pin, names, namespace):
    c.need(bundle_pin == BUNDLE_SHA256, 'fixed packaged primitive source only')
    c.need(sha256(bundle_bytes).hexdigest() == bundle_pin, 'primitive source bundle pin')
    bundle = json.loads(bundle_bytes)
    for name in names:
        entry = bundle['sources'][name]
        code = entry['code']
        c.need(sha256(code.encode()).hexdigest() == entry['isolated_definition_sha256'], 'definition source pin')
        tree = ast.parse(code)
        c.need(all((isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body)) and {node.name for node in tree.body} == set(entry['definitions']) and (len(tree.body) == len(entry['definitions'])), 'selected definitions only')
        exec(compile(tree, 'isolated:' + name, 'exec'), namespace)

def neural_model(kind, features, bundle_bytes, bundle_pin):
    import torch
    import numpy as np
    from torch import nn
    from torch.nn import functional as F
    ns = {'torch': torch, 'np': np, 'nn': nn, 'F': F, 'sqrt': math.sqrt, 'math': math}
    if kind == 'iTransformer':
        definitions(bundle_bytes, bundle_pin, ('it_attention', 'it_encoder', 'it_embedding'), ns)

        class Model(nn.Module):

            def __init__(self):
                super().__init__()
                self.e = ns['DataEmbedding_inverted'](5, 256, dropout=0.1)
                self.back = ns['Encoder']([ns['EncoderLayer'](ns['AttentionLayer'](ns['FullAttention'](False, 5, attention_dropout=0.1, output_attention=False), 256, 4), 256, 512, dropout=0.1, activation='gelu') for _ in range(2)], norm_layer=nn.LayerNorm(256))
                self.head = nn.Linear(256 * features, 1)

            def forward(self, x):
                c.need(x.ndim == 3 and tuple(x.shape[1:]) == (5, features), 'K5 shape')
                y, _ = self.back(self.e(x, None), attn_mask=None)
                return self.head(y.flatten(1)).squeeze(1)
        return Model()
    c.need(kind == 'ModernTCN', 'neural family')
    definitions(bundle_bytes, bundle_pin, ('modern_revin', 'modern_head', 'modern_model'), ns)

    class Model(nn.Module):

        def __init__(self):
            super().__init__()
            self.model = ns['ModernTCN'](task_name='classification', patch_size=1, patch_stride=1, stem_ratio=1, downsample_ratio=2, ffn_ratio=2, num_blocks=[2], large_size=[5], small_size=[3], dims=[56], dw_dims=[56], nvars=features, small_kernel_merged=False, backbone_dropout=0.1, head_dropout=0.0, use_multi_scale=False, revin=False, affine=False, subtract_last=False, freq=None, seq_len=5, c_in=(features,), individual=False, target_window=1, class_drop=0.0, class_num=1)

        def forward(self, x):
            c.need(x.ndim == 3 and tuple(x.shape[1:]) == (5, features), 'K5 shape')
            y = self.model(x.transpose(1, 2))
            c.need(tuple(y.shape) == (len(x), 1), 'ModernTCN binary shape')
            return y[:, 0]
    return Model()

class PortableBackend:

    def __init__(self, model, features, *, bundle_bytes, bundle_pin, guard):
        c.need(model in c.MODEL_TASK and features in (47, 36), 'model/width')
        self.name, self.features, self.guard = (model, features, guard)
        self.stage, self.restored, self.tokens = (0, False, set())
        import numpy as np
        self.np, self.model = (np, None)
        if model == 'RF':
            from sklearn.ensemble import RandomForestClassifier
            self.model = RandomForestClassifier(n_estimators=16, min_samples_leaf=3, max_depth=12, max_features='sqrt', random_state=c.MODEL_SEED, n_jobs=8, class_weight='balanced_subsample', warm_start=True)
        elif model == 'XGB':
            import xgboost as xgb
            self.xgb = xgb
        else:
            import torch
            self.torch = torch
            torch.set_num_threads(8)
            torch.manual_seed(c.MODEL_SEED)
            torch.backends.cuda.matmul.allow_tf32 = False
            torch.backends.cudnn.allow_tf32 = False
            torch.backends.cudnn.benchmark = False
            self.model = neural_model(model, features, bundle_bytes, bundle_pin).float().to('cpu')
            self.optimizer = torch.optim.AdamW(self.model.parameters(), lr=0.001, weight_decay=0.01, betas=(0.9, 0.999), eps=1e-08)
            self.loss = torch.nn.BCEWithLogitsLoss()


    def _array(self, values):
        k = 1 if c.MODEL_TASK[self.name] == 'event' else 5
        c.need(values and len(values) * k * self.features * 4 <= 134217728, 'dense byte bound')
        c.need(all((len(example) == k and all((len(v) == self.features for v in example)) for example in values)), 'input shape')
        return self.np.asarray([row[0] for row in values] if k == 1 else values, dtype=self.np.float32)

    def fit_next(self, fit):
        c.need(not self.restored and self.stage < c.CAPS[self.name][0], 'no post-selection refit/cap')
        fit.validate()
        stage = self.stage + 1
        self.guard('fit_native', stage)
        x, y = (self._array(fit.values), self.np.asarray(fit.labels, dtype=self.np.int32))
        if self.name == 'RF':
            self.model.set_params(n_estimators=16 * stage)
            self.model.fit(x, y)
        elif self.name == 'XGB':
            data = self.xgb.DMatrix(x, label=y, nthread=8)
            config = {'max_depth': 6, 'eta': 0.08, 'subsample': 1.0, 'colsample_bytree': 1.0, 'min_child_weight': 1.0, 'lambda': 1.0, 'alpha': 0.0, 'tree_method': 'hist', 'device': 'cpu', 'objective': 'binary:logistic', 'eval_metric': 'logloss', 'seed': c.MODEL_SEED, 'nthread': 8}
            self.model = self.xgb.train(config, data, num_boost_round=20, xgb_model=self.model)
        else:
            torch = self.torch
            self.model.train()
            a = torch.as_tensor(x, device='cpu')
            b = torch.as_tensor(y, device='cpu', dtype=torch.float32)
            order = self.np.random.default_rng(c.MODEL_SEED + stage).permutation(len(a))
            for offset in range(0, len(order), 32):
                self.guard('fit_batch', stage)
                indices = torch.as_tensor(order[offset:offset + 32], device='cpu')
                self.optimizer.zero_grad(set_to_none=True)
                loss = self.loss(self.model(a[indices]), b[indices])
                loss.backward()
                self.optimizer.step()
        self.guard('fit_complete', stage)
        self.stage = stage
        return stage

    def predict(self, values):
        c.need(self.stage > 0, 'predict after completed fit')
        x = self._array(values)
        if self.name == 'RF':
            return tuple(self.model.predict_proba(x)[:, 1].tolist())
        if self.name == 'XGB':
            return tuple(self.model.predict(self.xgb.DMatrix(x, nthread=8)).tolist())
        torch = self.torch
        self.model.eval()
        with torch.no_grad():
            tensor = torch.as_tensor(x, device='cpu')
            logits = torch.cat([self.model(chunk) for chunk in tensor.split(32)])
            return tuple(torch.sigmoid(logits).cpu().tolist())

    def snapshot(self):
        c.need(self.stage > 0 and (not self.restored), 'fresh fit snapshot only')
        if self.name == 'RF':
            body = pickle.dumps(self.model, protocol=5)
        elif self.name == 'XGB':
            body = bytes(self.model.save_raw(raw_format='ubj'))
        else:
            stream = io.BytesIO()
            self.torch.save(self.model.state_dict(), stream)
            body = stream.getvalue()
        c.need(len(body) <= 134217728, 'snapshot byte cap')
        token = (self.stage, sha256(body).hexdigest())
        self.tokens.add(token)
        return (token, body)

    def restore(self, snapshot):
        token, body = snapshot
        c.need(not self.restored and token in self.tokens and (sha256(body).hexdigest() == token[1]), 'same fresh trainer snapshot only')
        if self.name == 'RF':
            self.model = pickle.loads(body)
        elif self.name == 'XGB':
            self.model = self.xgb.Booster()
            self.model.load_model(bytearray(body))
        else:
            self.model.load_state_dict(self.torch.load(io.BytesIO(body), map_location='cpu', weights_only=True), strict=True)
            self.model.eval()
        self.stage, self.restored = (token[0], True)

BUNDLE_SHA256 = 'a4e2ba8db2f5703dddac73ca30855fc394d36f083c5280280273fd4345659ae0'

