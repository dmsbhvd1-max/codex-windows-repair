# Runs one new synthetic attribution test; never retries or launches another test.
param([ValidateSet('Run','Collect')][string]$Mode)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$evidence = Join-Path $env:RUNNER_TEMP 'm1-evidence'
$raw = Join-Path $env:RUNNER_TEMP 'm1-private-output'
$name = 'retained_backend_tests::m1_case::legacy_m1_simultaneous_capture_attribution_v9'
function PutJson([string]$name, $value) {
    $p = Join-Path $evidence $name
    $b = [Text.UTF8Encoding]::new($false).GetBytes(($value | ConvertTo-Json -Depth 8))
    $f = [IO.File]::Open($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $f.Write($b,0,$b.Length); $f.Flush($true) } finally { $f.Dispose() }
}
function Hash([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
if ($env:GITHUB_REPOSITORY -ne 'dmsbhvd1-max/codex-windows-repair' -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_RUN_ATTEMPT -ne '1') { throw 'Fresh disposable run required' }
if ($Mode -eq 'Run') {
    if (Test-Path -LiteralPath $raw) { throw 'One-use output path already exists' }
    $exe = $env:M1_TEST_EXE
    if (-not $exe -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'No compiled test' }
    $manifest = Get-Content (Join-Path $evidence 'executables.json') -Raw | ConvertFrom-Json
    foreach ($entry in $manifest) {
        $p = Join-Path ([IO.Path]::GetDirectoryName($exe)) $entry.relative_path
        $f = Get-Item -LiteralPath $p
        if ($f.Length -ne $entry.bytes -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Hash $p) -ne $entry.sha256) { throw 'Compiled/staged file changed before run' }
    }
    # Listing executes no test body. The exact test must exist once and not be ignored.
    $listing = @(& $exe $name --exact --list --format terse)
    $listExit = $LASTEXITCODE
    if ($listExit -ne 0 -or $listing.Count -ne 1 -or $listing[0] -ne "$($name): test") { throw 'Exact compiled M1 test discovery failed' }
    PutJson 'discovery.json' ([ordered]@{status='EXACT_NEW_TEST_FOUND';test=$name;listed_tests=1;tests_executed=0})
    New-Item -ItemType Directory -Path $raw | Out-Null
    PutJson 'started.json' ([ordered]@{status='ONE_M1_TEST_STARTED';utc=[DateTime]::UtcNow.ToString('o');test=$name;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT;input_commit=$env:GITHUB_SHA;automatic_retry=$false})
    # Raw native output remains only on this disposable runner. The collector
    # publishes structural allowlisted lines and bounded hashes, including on failure.
    & $exe $name --exact --test-threads=1 --nocapture 1> (Join-Path $raw 'stdout.log') 2> (Join-Path $raw 'stderr.log')
    $code = $LASTEXITCODE
    PutJson 'exit.json' ([ordered]@{status='M1_PROCESS_EXIT_OBSERVED';exit_code=$code;utc=[DateTime]::UtcNow.ToString('o');test=$name})
    if ($code -ne 0) { throw 'M1 measurement failed; no other fixture will be run' }
    exit 0
}

# This phase also runs after failure/timeout when the runner remains available.
# It does not touch fixture directories, processes, accounts or the held Job.
$started = Test-Path -LiteralPath (Join-Path $evidence 'started.json')
$exitPath = Join-Path $evidence 'exit.json'
$exited = $false
$exitCode = $null
$exitReceiptStatus = 'ABSENT'
$exitStream = $null
try {
    if (Test-Path -LiteralPath $exitPath -PathType Leaf) {
        $exitStream = [IO.File]::Open($exitPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $exitInitialBytes = $exitStream.Length
        [byte[]]$exitBuffer = New-Object byte[] 4097
        $exitCount = 0
        while ($exitCount -lt $exitBuffer.Length) {
            $n = $exitStream.Read($exitBuffer,$exitCount,$exitBuffer.Length-$exitCount)
            if ($n -eq 0) { break }
            $exitCount += $n
        }
        if ($exitCount -gt 4096 -or $exitInitialBytes -ne $exitCount -or $exitStream.Length -ne $exitCount) { throw 'Incomplete exit receipt' }
        $entry = [Text.UTF8Encoding]::new($false,$true).GetString($exitBuffer,0,$exitCount) | ConvertFrom-Json
        if ($entry.status -ne 'M1_PROCESS_EXIT_OBSERVED' -or $entry.test -ne $name -or $null -eq $entry.exit_code) { throw 'Invalid exit receipt' }
        $exitCode = $entry.exit_code
        $exited = $true
        $exitReceiptStatus = 'VALID'
    }
} catch { $exitReceiptStatus = 'UNREADABLE_OR_INVALID' } finally { if ($null -ne $exitStream) { $exitStream.Dispose() } }
$safe = [Collections.Generic.List[string]]::new()
$rawFiles = @()
$rejected = 0
$bounded = $true
$passSummaries = 0
foreach ($leaf in @('stdout.log','stderr.log')) {
    $p = Join-Path $raw $leaf
    $stream = $null
    try {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        $f = Get-Item -LiteralPath $p
        if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw [IO.IOException]::new('Reparse refused') }
        $stream = [IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $initialLength = $stream.Length
        [byte[]]$buffer = New-Object byte[] 524289
        $count = 0
        while ($count -lt $buffer.Length) {
            $n = $stream.Read($buffer,$count,$buffer.Length-$count)
            if ($n -eq 0) { break }
            $count += $n
        }
        $finalLength = $stream.Length
        [byte[]]$snapshot = New-Object byte[] $count
        [Buffer]::BlockCopy($buffer,0,$snapshot,0,$count)
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $digest = [BitConverter]::ToString($hasher.ComputeHash($snapshot)).Replace('-','').ToLowerInvariant() } finally { $hasher.Dispose() }
        $complete = $count -le 524288 -and $initialLength -eq $count -and $finalLength -eq $count
        $rawFiles += [ordered]@{name=$leaf;initial_bytes=$initialLength;final_bytes=$finalLength;snapshot_bytes=$count;snapshot_sha256=$digest;complete_bounded_snapshot=$complete;raw_published=$false}
        if (-not $complete) { $bounded=$false; continue }
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($snapshot)
        foreach ($original in ($text -split "`r?`n")) {
            $line = $original
            $prefix = "test $name ... "
            if ($line.StartsWith($prefix)) { $line = $line.Substring($prefix.Length) }
            if ($line -cmatch '^M1_(PRECHECK|OBSERVATION_STATUS|BOUNDARY|ROOT_STATUS|JOB_COUNTS|JOB_LIST|MEMBER_STATUS|CAPTURE_STATUS|HOST_MEMORY|SETTLEMENT|SETTLEMENT_STATUS|LIFETIME_TOTALS|ATTRIBUTION|MEASUREMENT|DISPOSITION) [A-Za-z0-9_ ={},:()?]+$') {
                $safe.Add($line)
            } elseif ($line -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s$') {
                $passSummaries++
                $safe.Add($line)
            } elseif ($line.Length -gt 0) { $rejected++ }
        }
    } catch {
        $bounded = $false
        $rawFiles += [ordered]@{name=$leaf;status='SNAPSHOT_UNAVAILABLE_OR_INVALID';error_type=$_.Exception.GetType().FullName;raw_published=$false}
    } finally { if ($null -ne $stream) { $stream.Dispose() } }
}
$checks = @(
    @($safe | Where-Object { $_ -cmatch '^M1_ROOT_STATUS before_known=true exit_known=true before_wait=Some\((0|258)\) exit_wait=Some\(0\) exit_wait_error=None exit_query=Some\(true\) exit_code=Some\(23\) exit_error=None$' }).Count -eq 1
    @($safe | Where-Object { $_ -cmatch '^M1_JOB_COUNTS before_total=[1-9][0-9]* exit_total=[1-9][0-9]* drained_total=[1-9][0-9]*$' }).Count -eq 1
    @($safe | Where-Object { $_ -cmatch '^M1_JOB_LIST query_ok=true query_error=None returned_bytes=(8|9|[1-9][0-9]|1[0-2][0-9]|13[0-6]) assigned=[0-9]+ listed=[0-9]+ complete=true root_id_known=true root_pid_matches=0 host_pid_matches=0 other_pid_count=[0-9]+$' }).Count -eq 1
    @($safe | Where-Object { $_ -cmatch '^M1_BOUNDARY initial_root=Some\(true\) exit_root=Some\(true\) drained_active=Some\([0-9]+\) host_before=Some\(false\) host_exit=Some\(false\) host_drained=Some\(false\)$' }).Count -eq 1
    @($safe | Where-Object { $_ -cmatch '^M1_PRECHECK held_job_settled=(true|false) ready=true cleanup_not_attempted=true$' }).Count -eq 1
    @($safe | Where-Object { $_ -cmatch '^M1_OBSERVATION_STATUS before=true exit=true drained=true baseline=true after=true active=true active_samples=[1-9][0-9]* failures=0$' }).Count -eq 1
    @($safe | Where-Object { $_ -ceq 'M1_ATTRIBUTION capture_host_outside_held_job=true' }).Count -eq 1
    @($safe | Where-Object { $_ -cmatch '^M1_MEASUREMENT baseline=[0-9]+ sampled_peak=[0-9]+ active_interval_sampled_peak=[0-9]+ after=[0-9]+ active_interval_samples=[1-9][0-9]* before=' }).Count -eq 1
    @($safe | Where-Object { $_ -ceq 'M1_DISPOSITION held_job_settled=true directories_removed=true ready=true' }).Count -eq 1
    @($safe | Where-Object { $_ -ceq 'M1_SETTLEMENT_STATUS reached_empty=true within_budget=true observations_valid=true complete_empty_list=true capture_host_outside=true sample_count_bounded=true' }).Count -eq 1
    @($safe | Where-Object { $_ -ceq 'M1_LIFETIME_TOTALS nondecreasing=true' }).Count -eq 1
)
$passed = $started -and $exited -and ($exitCode -eq 0) -and $bounded -and $passSummaries -eq 1 -and $rawFiles.Count -eq 2 -and ($checks -notcontains $false)
$status = if ($passed) { 'ONE_NEW_M1_BOUNDED_SETTLEMENT_TEST_PASSED' } elseif (-not $started) { 'M1_NOT_STARTED' } else { 'M1_FAILED_OR_UNCERTAIN' }
PutJson 'result.json' ([ordered]@{status=$status;run_id=$env:GITHUB_RUN_ID;input_commit=$env:GITHUB_SHA;test=$name;started=$started;exit_observed=$exited;exit_code=$exitCode;exit_receipt_status=$exitReceiptStatus;raw_files=$rawFiles;bounded_output=$bounded;withheld_nonempty_lines=$rejected;safe_lines=@($safe);passed_checks=$checks;runner_image=$env:ImageVersion;tests_repeated=$false;automatic_retry=$false;other_fixture_launched=$false;fixture_cleanup_claimed=$passed;held_job_settlement_claimed=$passed;settlement_scope='NATURAL_SAME_HELD_JOB_WITHIN_5000MS_101_SNAPSHOTS';immediate_zero_required=$false;lifetime_total_one_required=$false;v8_reclassified=$false;runner_disposal_proves_settlement=$false;hard_memory_limit_qualified=$false;descendant_closure_qualified=$false;original_host_tested=$false;historical_crash_resolved=$false;installation_qualified=$false})
Write-Output $status
if (-not $passed) { exit 1 }
exit 0
