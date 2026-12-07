# Finite native quota observations on one newly created disposable CI disk.
# This is not original-host isolation, controller admission or deployment.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest
$failureCode = $null
$lastObservation = $null
$failureType = $null
$failureLine = 0
$failureCategory = $null
$innerHresult = 0
$exceptionChain = @()

function RequireProbe([bool]$condition, [string]$code) {
    if (-not $condition) { $script:failureCode = $code; throw $code }
}
RequireProbe ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and $env:RUNNER_OS -eq 'Windows') 'HOSTED_WINDOWS_ONLY'
RequireProbe ($env:GITHUB_REPOSITORY -eq 'dmsbhvd1-max/codex-windows-repair' -and $env:GITHUB_REF -eq 'refs/heads/recovery-20261207') 'EXACT_REPOSITORY_BRANCH'
RequireProbe ($env:GITHUB_RUN_ID -match '^[0-9]+$' -and $env:GITHUB_RUN_ATTEMPT -match '^[0-9]+$') 'RUN_IDENTITY'
RequireProbe ($env:RUNNER_TEMP -match '^[A-Za-z]:\\[A-Za-z0-9_\\.-]+$') 'TEMP_PATH_SHAPE'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
RequireProbe ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'HOSTED_ADMIN_REQUIRED'
# The hosted controller may be RID500; test IO uses a new nonadmin identity.
# Reuse the executed ordinary case; its failed strict result cannot be cleared here.
$retainedOrdinaryPath = Join-Path $env:RUNNER_TEMP 'quota-retained-ordinary/quota-evidence/quota-result.json'
RequireProbe ((Get-FileHash -LiteralPath $retainedOrdinaryPath -Algorithm SHA256).Hash.ToLowerInvariant() -eq '012b8df606f5256f7f26018d8827d8c875cda9204948c4095c730f0cc776b0dc') 'RETAINED_ORDINARY_HASH'
$retainedOrdinary = Get-Content -LiteralPath $retainedOrdinaryPath -Raw | ConvertFrom-Json
RequireProbe ($retainedOrdinary.run_id -eq '47816093209' -and $retainedOrdinary.source_commit -eq 'f2fd5fafc6386258ad76baa69fbb67f6a93a0326' -and $retainedOrdinary.source_sha256 -eq '787540bb44637f223345de0251ad97f17acc120b8c2ef8e19d699dd9564a7f21') 'RETAINED_ORDINARY_IDENTITY'
RequireProbe ($retainedOrdinary.failure_code -eq 'LOGICAL_QUOTA_BOUND_NOT_EXACT' -and $retainedOrdinary.last_observation.case -eq 'ordinary_aggregate' -and $retainedOrdinary.last_observation.logical_bytes -eq 2097152 -and $retainedOrdinary.last_observation.charged_bytes -eq 2099200 -and $retainedOrdinary.last_observation.rejection_code -eq 112) 'RETAINED_ORDINARY_FAILED_CRITERION'
$probeRoot = Join-Path $env:RUNNER_TEMP "quota-fixture-$($env:GITHUB_RUN_ID)-$($env:GITHUB_RUN_ATTEMPT)"
$evidence = Join-Path $env:RUNNER_TEMP 'quota-evidence'
RequireProbe (-not (Test-Path -LiteralPath $probeRoot) -and -not (Test-Path -LiteralPath $evidence)) 'FRESH_NAMESPACE_ONLY'
[IO.Directory]::CreateDirectory($probeRoot) | Out-Null
[IO.Directory]::CreateDirectory($evidence) | Out-Null
Copy-Item -LiteralPath $retainedOrdinaryPath -Destination (Join-Path $evidence 'retained-ordinary-failure.json')
$image = Join-Path $probeRoot 'owned-test.vhd'
$createScript = Join-Path $probeRoot 'create-only.txt'
$attachScript = Join-Path $probeRoot 'attach-owned-only.txt'
$explicitAttachFilterConfigured = $false
$quota = $null
$quotaUser = $null
$quotaOwner = $null
$quotaName = "q$($env:GITHUB_RUN_ID)$($env:GITHUB_RUN_ATTEMPT)"
$accountCreated = $false
$accountRemoved = $false
$tokenClosed = $false
$userIdentityVerified = $false
$securePassword = $null
$passwordText = $null
$volumeRoot = $null
$diskIdentity = $null
$diskNumber = $null
$mountAttempted = $false
$detached = $false
$removed = $false
$comReleased = $true
$success = $false
$phase = 'COMPILE_FINITE_IO'
$errorCode = 0
$cases = [Collections.Generic.List[object]]::new()
$fileAclObservations = [Collections.Generic.List[object]]::new()
$limit = 2097152L

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Security.Principal;
public static class FiniteQuotaIo {
    static SafeAccessTokenHandle userToken;
    static string expectedSid;
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool LogonUserW(string user, string domain, string password, int kind, int provider, out SafeAccessTokenHandle token);
    public static void ConfigureUser(string user, string password, string sid) {
        if(userToken!=null || sid.EndsWith("-500") || sid=="S-1-5-32-544") throw new InvalidOperationException();
        SafeAccessTokenHandle opened;
        if(!LogonUserW(user,".",password,2,0,out opened)) {
            int error=Marshal.GetLastWin32Error(); if(opened!=null) opened.Dispose();
            throw new System.ComponentModel.Win32Exception(error);
        }
        userToken=opened; expectedSid=sid;
        AsUser(()=>0);
    }
    static int AsUser(Func<int> action) {
        if(userToken==null || userToken.IsInvalid || userToken.IsClosed) throw new InvalidOperationException();
        return WindowsIdentity.RunImpersonated(userToken,()=> {
            using(var current=WindowsIdentity.GetCurrent()) {
                if(current.User.Value!=expectedSid || new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator)) throw new InvalidOperationException();
                return action();
            }
        });
    }
    public static bool CloseUser() {
        var token=userToken; userToken=null; expectedSid=null;
        if(token==null) return true;
        token.Dispose(); return token.IsClosed;
    }
    public static int Write(string path, long offset, int count) { return AsUser(()=>WriteOwned(path,offset,count)); }
    public static int Length(string path, long length) { return AsUser(()=>LengthOwned(path,length)); }
    public static int Attribute(string path, bool sparse) { return AsUser(()=>AttributeOwned(path,sparse)); }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool SetFilePointerEx(SafeFileHandle file, long distance, out long result, uint method);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool WriteFile(SafeFileHandle file, byte[] bytes, uint count, out uint written, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool FlushFileBuffers(SafeFileHandle file);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool SetEndOfFile(SafeFileHandle file);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle file, uint code, byte[] input, uint inputSize, IntPtr output, uint outputSize, out uint returned, IntPtr overlapped);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint GetCompressedFileSizeW(string path, out uint high);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetDiskFreeSpaceExW(string root, out ulong availableToCaller, out ulong total, out ulong totalFree);
    static SafeFileHandle Open(string path) {
        var h=CreateFileW(path,0xc0000000,0,IntPtr.Zero,3,0,IntPtr.Zero);
        if(h.IsInvalid) { int e=Marshal.GetLastWin32Error(); h.Dispose(); throw new System.ComponentModel.Win32Exception(e); }
        return h;
    }
    static int WriteOwned(string path, long offset, int count) {
        if(offset<0 || offset>2097152 || count<1 || count>1048576) throw new ArgumentOutOfRangeException();
        using(var h=Open(path)) {
            long position; uint written;
            if(!SetFilePointerEx(h,offset,out position,0)) return Marshal.GetLastWin32Error();
            if(!WriteFile(h,new byte[count],(uint)count,out written,IntPtr.Zero)) return Marshal.GetLastWin32Error();
            if(written!=(uint)count) return -1;
            if(!FlushFileBuffers(h)) return Marshal.GetLastWin32Error();
            return 0;
        }
    }
    static int LengthOwned(string path, long length) {
        if(length<0 || length>2097153) throw new ArgumentOutOfRangeException();
        using(var h=Open(path)) {
            long position;
            if(!SetFilePointerEx(h,length,out position,0)) return Marshal.GetLastWin32Error();
            if(!SetEndOfFile(h)) return Marshal.GetLastWin32Error();
            if(!FlushFileBuffers(h)) return Marshal.GetLastWin32Error();
            return 0;
        }
    }
    static int AttributeOwned(string path, bool sparse) {
        using(var h=Open(path)) {
            // winioctl.h CTL_CODE(FILE_DEVICE_FILE_SYSTEM,49/16,METHOD_BUFFERED,0/3).
            uint code=sparse ? 0x000900c4u : 0x0009c040u;
            byte[] input=sparse ? null : new byte[]{1,0}; uint returned;
            return DeviceIoControl(h,code,input,(uint)(input==null?0:input.Length),IntPtr.Zero,0,out returned,IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
        }
    }
    public static long Allocated(string path) {
        uint high; uint low=GetCompressedFileSizeW(path,out high);
        if(low==0xffffffff) { int error=Marshal.GetLastWin32Error(); if(error!=0) throw new System.ComponentModel.Win32Exception(error); }
        return ((long)high<<32)|low;
    }
    public static ulong PhysicalFree(string root) {
        ulong available, total, free;
        if(!GetDiskFreeSpaceExW(root,out available,out total,out free)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return free;
    }
}
'@

function GetOwnedProbeDisk {
    $found = @(Get-DiskImage -ImagePath $image | Get-Disk)
    RequireProbe ($found.Count -eq 1) 'ONE_OWNED_DISK'
    $d = $found[0]
    # Storage's displayed BusType is adapted; inspect the underlying typed CIM values.
    $busType = $d.CimInstanceProperties['BusType'].Value
    $diskSize = $d.CimInstanceProperties['Size'].Value
    $isBoot = $d.CimInstanceProperties['IsBoot'].Value
    $isSystem = $d.CimInstanceProperties['IsSystem'].Value
    RequireProbe ($busType -is [uint16] -and $diskSize -is [uint64] -and $isBoot -is [bool] -and $isSystem -is [bool]) 'TYPED_DISK_PROPERTIES_REQUIRED'
    $script:lastObservation = [ordered]@{kind='owned_disk_shape';bus_type=$busType;disk_bytes=$diskSize;is_boot=$isBoot;is_system=$isSystem}
    RequireProbe ($busType -eq 15 -and $diskSize -eq 67108864 -and -not $isBoot -and -not $isSystem) 'OWNED_VHD_SHAPE'
    if ($null -ne $diskIdentity) { RequireProbe ($d.UniqueId -eq $diskIdentity -and $d.Number -eq $diskNumber) 'OWNED_DISK_IDENTITY_CHANGED' }
    return $d
}
function RequireOwnedProbeVolume {
    $d = GetOwnedProbeDisk
    $p = Get-Partition -DriveLetter $volumeRoot.Substring(0,1)
    RequireProbe ($p.DiskNumber -eq $d.Number) 'VOLUME_MAPPING_CHANGED'
}
function NewOwnedProbeFile([string]$path) {
    RequireOwnedProbeVolume
    RequireProbe ($path.StartsWith($volumeRoot, [StringComparison]::OrdinalIgnoreCase)) 'OUTPUT_ROOT'
    [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None).Dispose()
    $acl = Get-Acl -LiteralPath $path
    $modify = [Security.AccessControl.FileSystemRights]::Modify
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $beforeRules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    $beforeAllow = @($beforeRules | Where-Object { $_.IdentityReference.Value -eq $quotaOwner.SID.Value -and $_.AccessControlType -eq $allow -and ($_.FileSystemRights -band $modify) -eq $modify }).Count
    $denyCount = @($beforeRules | Where-Object { $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny }).Count
    $acl.SetOwner($quotaOwner.SID)
    # Grant only the intended fresh identity on this just-created test file.
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($quotaOwner.SID,$modify,$allow))
    Set-Acl -LiteralPath $path -AclObject $acl
    $readback = Get-Acl -LiteralPath $path
    $ownerMatches = $readback.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $quotaOwner.SID.Value
    $afterAllow = @($readback.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $quotaOwner.SID.Value -and $_.AccessControlType -eq $allow -and ($_.FileSystemRights -band $modify) -eq $modify }).Count
    $fileAclObservations.Add([ordered]@{file=[IO.Path]::GetFileName($path);before_matching_allow_rules=$beforeAllow;before_deny_rules=$denyCount;after_explicit_matching_allow_rules=$afterAllow;owner_matches=$ownerMatches})
    RequireProbe ($ownerMatches) 'FILE_OWNER_MISMATCH'
    RequireProbe ($afterAllow -ge 1) 'EXPLICIT_FILE_MODIFY_GRANT_REQUIRED'
}
function ReleaseProbeCom([ref]$reference) {
    $value = $reference.Value
    $reference.Value = $null
    if ($null -ne $value) {
        try { [Runtime.InteropServices.Marshal]::FinalReleaseComObject($value) | Out-Null }
        catch { $script:comReleased = $false }
    }
}
function GetProbeUsage {
    $entry = $quota.FindUser("$env:COMPUTERNAME\$quotaName")
    try { $usage = [long]$entry.QuotaUsed } finally { ReleaseProbeCom ([ref]$entry) }
    RequireProbe $script:comReleased 'COM_RELEASE_FAILED'
    return $usage
}
function RequireProbeQuotaReady {
    $until = [DateTime]::UtcNow.AddSeconds(30)
    while ($quota.QuotaFileIncomplete -or $quota.QuotaFileRebuilding) {
        RequireProbe ([DateTime]::UtcNow -lt $until) 'QUOTA_NOT_READY'
        Start-Sleep -Milliseconds 100
    }
}
try {
    $phase = 'CREATE_FRESH_FINITE_NONADMIN_USER'
    RequireProbe ($quotaName -match '^q[0-9]{2,19}$' -and $quotaName.Length -le 20) 'USER_NAME_BOUND'
    RequireProbe (@(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -eq $quotaName }).Count -eq 0) 'FRESH_USER_REQUIRED'
    $passwordText = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)) + 'aA1!'
    $securePassword = ConvertTo-SecureString -String $passwordText -AsPlainText -Force
    $quotaOwner = New-LocalUser -Name $quotaName -Password $securePassword -AccountExpires (Get-Date).AddHours(1) -Description 'Disposable finite quota CI fixture'
    $accountCreated = $true
    RequireProbe ($quotaOwner.SID.Value -notmatch '-500$' -and $quotaOwner.SID.Value -ne 'S-1-5-32-544' -and $quotaOwner.SID.Value -ne $identity.User.Value) 'NON_BUILTIN_OWNER_REQUIRED'
    Add-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')) -Member $quotaOwner
    [FiniteQuotaIo]::ConfigureUser($quotaName,$passwordText,$quotaOwner.SID.Value)
    $userIdentityVerified = $true
    $passwordText = $null
    $securePassword.Dispose()
    $securePassword = $null
    $phase = 'CREATE_FRESH_VHD_ONLY' 
    [IO.File]::WriteAllText($createScript,"create vdisk file=`"$image`" maximum=64 type=fixed`r`nexit`r`n")
    & "$env:SystemRoot\System32\diskpart.exe" /s $createScript | Out-Null
    RequireProbe ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $image -PathType Leaf)) 'CREATE_VHD_FAILED'
    RequireProbe ((Get-Item -LiteralPath $image).Length -ge 67108864 -and (Get-Item -LiteralPath $image).Length -le 68157440) 'VHD_FILE_BOUND'
    $phase = 'PREPARE_EXACT_VHD_USER_FILTER'
    RequireProbe ($quotaOwner.SID.Value -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$') 'FRESH_LOCAL_OWNER_SID_SHAPE'
    $attachFilter = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;$($quotaOwner.SID.Value))"
    # A VHD user filter is separate from each NTFS file's permission checks.
    # Only this owned image, SYSTEM, administrators and the fresh test SID are named.
    [IO.File]::WriteAllText($attachScript,"select vdisk file=`"$image`"`r`nattach vdisk sd=$attachFilter`r`nexit`r`n")
    # DiskPart requires at least 15 seconds between consecutive scripts.
    Start-Sleep -Seconds 15
    $phase = 'ATTACH_OWNED_VHD_EXPLICIT_USER_FILTER'
    $mountAttempted = $true
    & "$env:SystemRoot\System32\diskpart.exe" /s $attachScript | Out-Null
    RequireProbe ($LASTEXITCODE -eq 0) 'ATTACH_VHD_FAILED'
    $explicitAttachFilterConfigured = $true
    $phase = 'VERIFY_ATTACHED_OWNED_VHD'
    $disk = GetOwnedProbeDisk
    RequireProbe ($disk.PartitionStyle -eq 'RAW') 'FRESH_RAW_DISK_REQUIRED'
    $diskIdentity = $disk.UniqueId
    $diskNumber = $disk.Number
    RequireProbe (-not [string]::IsNullOrWhiteSpace($diskIdentity)) 'DISK_IDENTITY_REQUIRED'
    $phase = 'FORMAT_ONLY_OWNED_NEW_PARTITION'
    $disk = Initialize-Disk -InputObject $disk -PartitionStyle GPT -PassThru
    $verifiedDisk = GetOwnedProbeDisk
    $partition = New-Partition -DiskNumber $verifiedDisk.Number -UseMaximumSize -AssignDriveLetter
    RequireProbe ($partition.DiskNumber -eq $diskNumber) 'PARTITION_IDENTITY'
    $volume = Format-Volume -Partition $partition -FileSystem NTFS -AllocationUnitSize 4096 -NewFileSystemLabel 'quota-fixture' -Confirm:$false
    $volumeRoot = "$($volume.DriveLetter):\"
    RequireProbe ($volumeRoot -match '^[A-Za-z]:\\$' -and $volumeRoot -ne ([IO.Path]::GetPathRoot($env:SystemRoot)) -and $volumeRoot -ne ([IO.Path]::GetPathRoot($env:RUNNER_TEMP))) 'PRIVATE_VOLUME_ONLY'
    RequireOwnedProbeVolume
    $rootAcl = Get-Acl -LiteralPath $volumeRoot
    $rootAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($quotaOwner.SID,[Security.AccessControl.FileSystemRights]::Modify,[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    Set-Acl -LiteralPath $volumeRoot -AclObject $rootAcl
    $phase = 'QUOTA_ON_OWNED_VOLUME_ONLY' 
    $quota = New-Object -ComObject Microsoft.DiskQuota.1
    $quota.Initialize($volumeRoot,$true)
    $quota.QuotaState = 1
    RequireProbeQuotaReady
    $quotaUser = $quota.AddUser("$env:COMPUTERNAME\$quotaName")
    $quotaUser.QuotaThreshold = $limit
    $quotaUser.QuotaLimit = $limit
    RequireProbe ($quotaUser.QuotaLimit -eq $limit) 'QUOTA_LIMIT_READBACK'
    ReleaseProbeCom ([ref]$quotaUser)
    RequireProbe $comReleased 'COM_RELEASE_FAILED'
    $quota.QuotaState = 2
    RequireProbeQuotaReady
    RequireProbe ($quota.QuotaState -eq 2 -and (GetProbeUsage) -eq 0) 'EXACT_INITIAL_QUOTA_REQUIRED'
    foreach ($case in @('alternate_stream','compressed','sparse')) {
        $phase = "CASE_$case"
        RequireOwnedProbeVolume
        RequireProbe ((GetProbeUsage) -eq 0) 'CASE_BASELINE_NOT_ZERO'
        $first = Join-Path $volumeRoot "$case.bin"
        $second = Join-Path $volumeRoot "$case-second.bin"
        NewOwnedProbeFile $first
        if ($case -eq 'alternate_stream') {
            $second = "$first`:probe"
            [IO.File]::Open($second,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None).Dispose()
            RequireProbe ([FiniteQuotaIo]::Write($first,0,1048576) -eq 0 -and [FiniteQuotaIo]::Write($second,0,1048576) -eq 0) 'WITHIN_LIMIT_STREAM_WRITE_FAILED'
            $physicalBefore = [FiniteQuotaIo]::PhysicalFree($volumeRoot)
            $rejected = [FiniteQuotaIo]::Write($second,1048576,1)
            $logicalBytes = [long](Get-Item -LiteralPath $first -Stream ':$DATA').Length + [long](Get-Item -LiteralPath $first -Stream 'probe').Length
        } elseif ($case -eq 'compressed') {
            RequireProbe ([FiniteQuotaIo]::Attribute($first,$false) -eq 0) 'COMPRESSION_FAILED'
            RequireProbe (((Get-Item -LiteralPath $first).Attributes -band [IO.FileAttributes]::Compressed) -ne 0) 'COMPRESSION_NOT_ACTIVE'
            RequireProbe ([FiniteQuotaIo]::Write($first,0,1048576) -eq 0 -and [FiniteQuotaIo]::Write($first,1048576,1048576) -eq 0) 'WITHIN_LIMIT_COMPRESSED_WRITE_FAILED'
            $physicalBefore = [FiniteQuotaIo]::PhysicalFree($volumeRoot)
            $rejected = [FiniteQuotaIo]::Write($first,$limit,1)
            $logicalBytes = (Get-Item -LiteralPath $first).Length
        } else {
            RequireProbe ([FiniteQuotaIo]::Attribute($first,$true) -eq 0) 'SPARSE_FAILED'
            RequireProbe (((Get-Item -LiteralPath $first).Attributes -band [IO.FileAttributes]::SparseFile) -ne 0) 'SPARSE_NOT_ACTIVE'
            RequireProbe ([FiniteQuotaIo]::Length($first,$limit) -eq 0) 'WITHIN_LIMIT_SPARSE_LENGTH_FAILED'
            $physicalBefore = [FiniteQuotaIo]::PhysicalFree($volumeRoot)
            $rejected = [FiniteQuotaIo]::Length($first,$limit+1)
            $logicalBytes = (Get-Item -LiteralPath $first).Length
        }
        $charged = GetProbeUsage
        $physicalAfter = [FiniteQuotaIo]::PhysicalFree($volumeRoot)
        $lastObservation = [ordered]@{case=$case;rejection_code=$rejected;logical_bytes=$logicalBytes;charged_bytes=$charged;physical_free_before=$physicalBefore;physical_free_after=$physicalAfter}
        RequireProbe ($physicalBefore -ge 8388608 -and $physicalAfter -ge 8388608) 'PHYSICAL_DISK_HEADROOM_REQUIRED'
        RequireProbe ($rejected -in @(39,112)) 'EXPECTED_DISK_FULL_REJECTION_MISSING'
        $exactQuotaBound = $logicalBytes -eq $limit -and $charged -eq $limit
        # A fully observed accounting mismatch is recorded as failure; it is never waived.
        $allocatedBytes = $null
        if ($case -in @('compressed','sparse')) {
            $allocatedBytes = [FiniteQuotaIo]::Allocated($first)
            RequireProbe ($allocatedBytes -ge 0 -and $allocatedBytes -lt $logicalBytes) 'ALLOCATION_DIFFERENCE_NOT_OBSERVED'
        }
        $cases.Add([ordered]@{case=$case;status=$(if($exactQuotaBound){'PASS'}else{'FAIL'});failure_code=$(if($exactQuotaBound){$null}else{'LOGICAL_QUOTA_BOUND_NOT_EXACT'});limit_bytes=$limit;charged_bytes=$charged;logical_bytes=$logicalBytes;allocated_bytes=$allocatedBytes;physical_free_before=$physicalBefore;physical_free_after=$physicalAfter;overflow_attempt_bytes=1;rejection_code=$rejected})
        RequireOwnedProbeVolume
        [IO.File]::Delete($first)
        RequireProbe ((GetProbeUsage) -eq 0) 'CASE_USAGE_NOT_RELEASED'
    }
    $success = $cases.Count -eq 3 -and @($cases | Where-Object { $_.status -ne 'PASS' }).Count -eq 0
} catch {
    $errorCode = $_.Exception.HResult
    $failureType = $_.Exception.GetType().FullName
    $failureLine = [int]$_.InvocationInfo.ScriptLineNumber
    $failureCategory = $_.CategoryInfo.Category.ToString()
    $currentException = $_.Exception
    $chain = [Collections.Generic.List[object]]::new()
    for ($depth=0; $depth -lt 4 -and $null -ne $currentException; $depth++) {
        $nativeError = $null
        if ($currentException -is [ComponentModel.Win32Exception]) { $nativeError=$currentException.NativeErrorCode }
        $chain.Add([ordered]@{type=$currentException.GetType().FullName;hresult=$currentException.HResult;native_error=$nativeError})
        $currentException = $currentException.InnerException
    }
    $exceptionChain = $chain.ToArray()
    if ($null -ne $_.Exception.InnerException) { $innerHresult = $_.Exception.InnerException.HResult }
    if ($null -eq $failureCode) { $failureCode = 'NATIVE_OR_RUNTIME_EXCEPTION' }
} finally {
    $passwordText = $null
    if ($null -ne $securePassword) { $securePassword.Dispose(); $securePassword=$null }
    try { $tokenClosed=[FiniteQuotaIo]::CloseUser() } catch { $tokenClosed=$false }
    ReleaseProbeCom ([ref]$quotaUser)
    ReleaseProbeCom ([ref]$quota)
    if ($mountAttempted) {
        try {
            Dismount-DiskImage -ImagePath $image -ErrorAction Stop | Out-Null
            $detached = -not (Get-DiskImage -ImagePath $image).Attached
        } catch { $detached = $false }
    }
    if ($detached -and (Test-Path -LiteralPath $image -PathType Leaf)) {
        try {
            [IO.File]::Delete($image)
            $removed = -not (Test-Path -LiteralPath $image)
        } catch { $removed = $false }
    }
    if ($accountCreated -and $null -ne $quotaOwner) {
        try {
            $currentUser = Get-LocalUser -SID $quotaOwner.SID -ErrorAction Stop
            RequireProbe ($currentUser.Name -eq $quotaName) 'CLEANUP_USER_IDENTITY'
            Remove-LocalUser -SID $quotaOwner.SID -ErrorAction Stop
            $accountRemoved = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -eq $quotaOwner.SID.Value }).Count -eq 0
        } catch { $accountRemoved=$false }
    }
    $result = [ordered]@{
        status = $(if ($success -and $detached -and $removed -and $comReleased -and $accountRemoved -and $tokenClosed) {'THREE_REMAINING_CASES_PASSED_ORDINARY_FAILURE_RETAINED'} else {'FAILED_OR_CLEANUP_UNCERTAIN_NO_RETRY'})
        source_commit=$env:GITHUB_SHA;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT
        source_sha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
        runner_image=$env:ImageVersion;os_version=[Environment]::OSVersion.Version.ToString();powershell=$PSVersionTable.PSVersion.ToString()
        case_count=$cases.Count;cases=$cases.ToArray();retained_ordinary_run='47816093209';retained_ordinary_sha256='012b8df606f5256f7f26018d8827d8c875cda9204948c4095c730f0cc776b0dc';retained_ordinary_strict_passed=$false;overall_quota_qualified=$false;ordinary_case_repeated=$false;file_acl_observations=$fileAclObservations.ToArray();last_phase=$phase;error_hresult=$errorCode;failure_code=$failureCode;failure_type=$failureType;failure_line=$failureLine;failure_category=$failureCategory;inner_hresult=$innerHresult;exception_chain=$exceptionChain;last_observation=$lastObservation
        explicit_attach_user_filter_configured=$explicitAttachFilterConfigured;attach_filter_scope='SYSTEM_ADMINISTRATORS_AND_FRESH_TEST_SID_ONLY';attach_filter_effective_descriptor_readback=$false
        vhd_capacity_bytes=67108864;quota_limit_bytes=$limit;owned_vhd_detached=$detached;owned_vhd_removed=$removed;com_handles_released=$comReleased
        current_owner_system_volume_quota_changed=$false;user_account_created=$accountCreated;owned_user_removed=$accountRemoved;user_token_closed=$tokenClosed;nonadmin_token_identity_verified=$userIdentityVerified;original_host_tested=$false
        cumulative_write_quota_proved=$false;private_profile_confinement_proved=$false;controller_output_composition_proved=$false
        frozen_fixture_admitted=$false;installation_qualified=$false;deployment=$false
    }
    $result | ConvertTo-Json -Depth 7 | Set-Content (Join-Path $evidence 'quota-result.json') -Encoding utf8
}
if (-not ($success -and $detached -and $removed -and $comReleased -and $accountRemoved -and $tokenClosed)) { throw "QUOTA_PROBE_FAILED_PHASE_$phase" }
Write-Output 'Three remaining finite quota cases passed; retained ordinary failure keeps overall quota qualification false.'
