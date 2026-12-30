// CLI boundary for the modular, permissionless, local-only fingerprint lab.
import path from "node:path";
import {fileURLToPath} from "node:url";
import {parseOptions, run} from "../fingerprint/runner.mjs";
export {parseOptions, run};

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  run(parseOptions(process.argv.slice(2))).then(report => {
    console.log(JSON.stringify({qualification: report.qualification, lab: report.lab?.summary,
      timing: report.lab?.timing, statuses: report.lab?.status_counts,
      errors: report.checks.filter(row => ["ERROR", "FAIL"].includes(row.status))}));
    process.exitCode = report.qualification === "FAIL" ? 1 : 0;
  }).catch(error => { console.error(error.message); process.exitCode = 1; });
}
