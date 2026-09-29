# Notes

This RQ measures the average number of transitive and peer dependencies of top `N` Cargo, Go, Maven, and npm packages, as well as the number of dependencies in the top `N` container images.

## Relevant scripts

### Pipelines

The following scripts obtain the top `N` list of the respective ecosystem and computes overall and average dependency counts.
The `applications` script looks at container images.

- `applications/pipeline.sh`
- `go/pipeline.sh`
- `mvn/pipeline.sh`
- `npm/pipeline.sh`
- `rust/pipeline.sh`

Run as:

```sh
cd <ECOSYSTEM>
./pipeline.sh <TOTAL> <PAGE_SIZE> <METRIC> | tee <TOTAL>-<METRIC>.log
```

Example:

```sh
cd <ECOSYSTEM>
./pipeline.sh 10000 1000 downloads | tee 10000-downloads.log
```

### Partial

The following scripts parse the log output of the pipeline and outputs numbers up to a given `N`.
This is useful because running the pipeline on, say, the top `10,000` packages usually yields fewer than `10,000` result.
Hence, this way you can easily extract the results for the top `9,000` from those logs.

- `applications/mid-run-analysis.sh`
- `go/mid-run-analysis.sh`
- `mvn/mid-run-analysis.sh`
- `npm/mid-run-analysis.sh`
- `rust/mid-run-analysis.sh`

Run as:

```sh
cd <ECOSYSTEM>
./mid-run-analysis.sh <PATH-TO-PIPELINE-LOG> <TOTAL>
```

Example:

```sh
cd <ECOSYSTEM>
./mid-run-analysis.sh ../<ECOSYSTEM>/10000-downloads.log 9000
```
