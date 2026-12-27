## Every test program writes its results as JUnit XML (build/results/<program>.xml), as the
## rules of the project say; tools/run-tests.py reads those files with an XML parser.
import std/[unittest, os, streams]

let resultsDir = getEnv("NIMHSM_RESULTS", getCurrentDir() / "build" / "results")
createDir resultsDir
let junit = newJUnitOutputFormatter(
  newFileStream(resultsDir / (getAppFilename().extractFilename & ".xml"), fmWrite)
)
addOutputFormatter(junit)
addQuitProc(
  proc() {.noconv.} =
    junit.close()
)
