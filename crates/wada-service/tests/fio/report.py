import json
import sys
from pathlib import Path

def rows(name):
    text = Path(name).read_text()
    assert "WADA_FINISHED" in text
    if name != "native.log":
        assert "WADA_UNMOUNTED" in text
    results = {}
    for chunk in text.split("BEGIN_WADA")[1:]:
        job = json.loads(chunk.split("END_WADA")[0])["jobs"][0]
        assert job["error"] == 0
        io = [job[k] for k in ("read","write") if job[k]["io_bytes"]]
        assert io
        latency = max(item["clat_ns"]["percentile"]["99.000000"] for item in io)
        sync = job["sync"]
        if job["jobname"] == "flush32":
            assert sync["total_ios"] > 0
        results[job["jobname"]] = [round(sum(i["bw_bytes"] for i in io)/1048576,2),
                                    round(sum(i["iops"] for i in io)),
                                    round(latency/1000), sync["total_ios"]]
    assert len(results) == 11
    return results

for name in sys.argv[1:]:
    print("WADA_RESULTS",name,json.dumps(rows(name),separators=(",",":")))
