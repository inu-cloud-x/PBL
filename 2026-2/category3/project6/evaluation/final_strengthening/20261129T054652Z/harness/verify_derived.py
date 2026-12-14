"""Replay actual raw-data aggregation and plotting before the final hash freeze."""
import hashlib,json,pathlib,subprocess
RUN=pathlib.Path(__file__).resolve().parents[1]
ROOT=RUN.parents[2]
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def summary():
    value=json.loads((RUN/'evaluation_summary.json').read_text())
    value.pop('generatedAt',None)
    return value
def run():
    before=summary()
    paths=[RUN/name for name in ['test_case_results.csv','performance_summary.csv','performance_run_level.csv','lifecycle_summary.csv']]
    paths+=list((RUN/'figures').glob('*.png'))
    hashes={str(p.relative_to(RUN)):digest(p) for p in paths}
    with (RUN/'raw/derived_replay.log').open('w') as log:
        result=subprocess.run([str(ROOT/'.venv/bin/python'),'harness/plots.py'],cwd=RUN,stdout=log,stderr=subprocess.STDOUT)
    checks={name:digest(RUN/name)==value for name,value in hashes.items()}
    record={'exitCode':result.returncode,'aggregateResultsIdenticalExcludingGeneratedAt':before==summary(),'csvAndPngHashMatches':checks,'pngFiguresChecked':sum(name.endswith('.png') for name in checks),'svgCreationMetadataExcludedFromByteEqualityCheck':True,'rawDataResampled':False}
    (RUN/'raw/aggregation_replay_verification.json').write_text(json.dumps(record,indent=2))
    assert result.returncode==0 and record['aggregateResultsIdenticalExcludingGeneratedAt'] and all(checks.values()),record
    print(json.dumps({'verdict':'PASS','derivedFilesChecked':len(checks),'pngFiguresChecked':record['pngFiguresChecked']}))
if __name__=='__main__':run()
