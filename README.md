# ESXi 8.x / ESX 9.x to VCF 9.1.1 Readiness Audit (`audit-esxi8-to-vcf9-readiness.ps1`)

**Author:** Russell Hamker ([@butch7903](https://github.com/butch7903))  
**Links:** [https://linktr.ee/russellhamker](https://linktr.ee/russellhamker)   

---

## Overview

`audit-esxi8-to-vcf9-readiness.ps1` is a lightweight PowerCLI auditing script that evaluates **ESXi 8.x** hosts for upgrade readiness to **VMware Cloud Foundation (VCF) 9.1.1 / ESX 9.1.1** and documents full hardware, firmware, storage, networking, and VIB baselines for **ESX 9.x** hosts.

Instead of importing the full [VCF.PowerCLI](https://www.powershellgallery.com/packages/VCF.PowerCLI) metapackage, the script loads only `VMware.VimAutomation.Core` and `VMware.VimAutomation.Storage`. It connects to a single ESXi/ESX host, a custom list of hosts, one or more vCenter Clusters, or all hosts managed by a VCSA, and exports a normalized **1-row-per-host CSV report** into `./ESX9_Readiness_Reports/`.

---

## Key Capabilities

* **Deterministic Alphanumeric Ordering:** When running with `-Cluster` or `-AllVCSAHosts`, clusters are processed in alphanumeric naming order, printing the cluster header first, followed by each `VMHost` in alphanumeric naming order (and standalone hosts last when `-AllVCSAHosts` is used).
* **Dual-Branch Support (ESXi 8.x & ESX 9.x):**
  * **ESXi 8.x Hosts:** Evaluates upgrade readiness against ESX 9.1.1 CPU, driver, VIB, boot media, SMART health, and vVol deprecation rules.
  * **ESX 9.x Hosts:** Documents `v9.x (<version>)` while capturing the complete hardware, firmware, and VIB inventory baseline.
* **Cluster Peer Hardware & Datastore Consistency Validation:** Compares every connected host in a cluster against its cluster peers and flags mismatches across:
  * Total `VMNIC` count and per-adapter `VMNIC#_Connected` (`True`/`False`) link states
  * Total `vmhba` storage adapter count
  * Total `OtherPCI` device count (non-NIC / non-HBA PCI devices)
  * Local physical drive count (`HostLocalDriveCount`)
  * Whole-number rounded-down RAM in GB (`HostRAMTotalGB`)
  * Mounted datastore counts (`FiberChannelVMFSCount`, `iSCSIVMFSCount`, `NFSVMFSCount`, `vSANDatastoreCount`, `vVOLDatastoreCount`)
* **Boot Media & SMART Health Inspection:**
  * Correlates the boot drive via `IsBootDevice -eq $true` and resolves `BootMediaDevice`, `BootMediaType` (USB, SD/Flash, BOSS M.2, NVMe, SATA, SAS, Fibre Channel, FCoE, iSCSI, Local RAID), `BootMediaCapacity`, and `BootMediaPersistence` (`OSDATA` / scratch persistence).
  * Evaluates local drive SMART and NVMe logs into a binary `SmartWearMetrics` status (`healthy` or `nothealthy`).
* **CPU, VIB & vVol Deprecation Checks with Broadcom KB Links:**
  * Flags unsupported/discontinued CPUs and 2nd Gen Intel Xeon Scalable / AMD EPYC Rome CPUs requiring HCL SKU verification ([Broadcom KB 318697](https://knowledge.broadcom.com/external/article/318697)).
  * Flags deprecated `vmklinux`/legacy drivers and unsupported devices ([Broadcom KB 391170](https://knowledge.broadcom.com/external/article/391170)).
  * Flags conflicting 3rd-party/OEM/`CommunitySupported` VIBs blocking upgrades ([Broadcom KB 314624](https://knowledge.broadcom.com/external/article/314624) & [Broadcom KB 425425](https://knowledge.broadcom.com/external/article/425425)) and image remediation guidance ([Broadcom KB 394653](https://knowledge.broadcom.com/external/article/394653)), outputting a comma-separated `VIBsToRemove` summary column.
  * Flags mounted vVol datastores (`vVOLDatastoreCount >= 1`) with [Broadcom KB 401070](https://knowledge.broadcom.com/external/article/401070).
* **Platform Security, BIOS & BMC Telemetry:** Captures BIOS version, BMC firmware version, BMC IPv4 address, reverse DNS `BMCFQDN`, `TPMModuleInstalled` (`True`/`False`), `SecureBootEnabled`, `QuickBootEnabled`, and `VirtualizationModeEnabled`.
* **Normalized 1-Row-Per-Host CSV Export:** Expands dynamic per-host attributes (`VMNIC0..N`, `vmhbaX..Z`, `OtherNonVMwareVIB1..N`, `UninstallVIB1..N`) into aligned columns across every host in the report.

---

## Prerequisites

* PowerShell 5.1 or PowerShell 7+
* `VMware.VimAutomation.Core` and `VMware.VimAutomation.Storage` (included in [VCF.PowerCLI](https://www.powershellgallery.com/packages/VCF.PowerCLI) / `VMware.PowerCLI`: `Install-Module -Name VCF.PowerCLI -Scope CurrentUser`)
* Network connectivity and read/ESXCLI query permissions to target vCenter Server (`VCSA`) or standalone ESXi/ESX hosts

---

## Parameters

| Parameter | Required | Parameter Set | Default | Description |
| :--- | :---: | :--- | :--- | :--- |
| `-Server` | Yes | All | — | FQDN or IP address of the vCenter Server (`VCSA`) or standalone ESXi/ESX host. |
| `-VMHost` | Yes | `ByHost` | — | One or more ESXi/ESX host FQDNs/IPs to audit. |
| `-Cluster` | Yes | `ByCluster` | — | One or more vCenter cluster names (supports wildcards) to audit in alphanumeric order. |
| `-AllVCSAHosts` | No | `AllHosts` | Default Set | Audits all clusters and hosts connected to `-Server` in alphanumeric order (default behavior when `-VMHost` and `-Cluster` are omitted). |
| `-Credential` | Yes | All | — | `PSCredential` object for vCenter or ESXi/ESX authentication. |
| `-OutputFolderName` | No | All | `ESX9_Readiness_Reports` | Subdirectory created in the script's directory to store exported CSV reports. |
| `-ValidationTimeout` | No | All | `30` | Maximum connection retry attempts (60-second interval between retries; stops immediately on invalid credentials). |

---

## Output File Naming

Reports are saved automatically to `./ESX9_Readiness_Reports/` using a timestamped filename (`yyyy-MM-dd_HH-mm`) so multiple runs on the same day do not overwrite previous exports:

* **Single Host (`-VMHost` with 1 host):**  
  `./ESX9_Readiness_Reports/<yyyy-MM-dd_HH-mm>-<VMHostShortName>.csv`
* **Multiple Hosts, Cluster(s), or All VCSA Hosts:**  
  `./ESX9_Readiness_Reports/<yyyy-MM-dd_HH-mm>-<VCSAFQDN>.csv`

---

## Usage Examples

### Example 1 — Entire VCSA Inventory (All Clusters & Hosts in Alphanumeric Order)
Outputs: `.\ESX9_Readiness_Reports\yyyy-MM-dd_HH-mm-vcenter01.domain.local.csv`

```powershell
$Cred = Get-Credential -Username "administrator@vsphere.local" -Message "Enter vCenter credentials:"
$VCSA = "vcenter01.domain.local"

# Explicit switch for all hosts across every cluster + standalone hosts in VCSA
./audit-esxi8-to-vcf9-readiness.ps1 `
    -Server $VCSA `
    -AllVCSAHosts `
    -Credential $Cred

# Or omit -AllVCSAHosts since AllHosts is the default parameter set
./audit-esxi8-to-vcf9-readiness.ps1 `
    -Server $VCSA `
    -Credential $Cred
```

### Example 2 — Entire VCSA Inventory using service account svc_vcf9_audit@vsphere.local (All Clusters & Hosts in Alphanumeric Order)
Outputs: `.\ESX9_Readiness_Reports\yyyy-MM-dd_HH-mm-vcenter01.domain.local.csv`

```powershell
$Cred = Get-Credential -Username "svc_vcf9_audit@vsphere.local" -Message "Enter vCenter credentials:"
$VCSA = "vcenter01.domain.local"

# Explicit switch for all hosts across every cluster + standalone hosts in VCSA
./audit-esxi8-to-vcf9-readiness.ps1 `
    -Server $VCSA `
    -AllVCSAHosts `
    -Credential $Cred

```

## Setting Up a Least-Privilege Read-Only Service Account on VCSA

Because `Get-EsxCli -V2` executes read-only ESXCLI namespaces (`network`, `storage`, `hardware`, `software`, `system`) proxied through vCenter (`vpxd`), a standard vCenter **Read-Only** role alone is insufficient—vCenter requires **Host > Configuration** read/query privileges (`Host.Config.*`) to invoke `vim.EsxCliSystem` methods without granting host modification rights.

### Create the Custom Role and Assign Permissions via PowerCLI

Connect to your VCSA as an administrator (`administrator@vsphere.local`) and run the following commands to create a dedicated `VCF9-Readiness-Auditor` role, create a local SSO service account (`svc-vcf9-audit@vsphere.local`), and assign it at the root vCenter level with propagation enabled:

```powershell
# Specify all Variables
$VCSA = "hamvc01.hamker.local"
$AdminUser = "administrator@vsphere.local"      # Ensure to use administrator@vsphere.local to create role/user/set user to role
$UserAccount = "svc_vcf9_audit"
$FirstName   = "svc"
$LastName    = "vcf9_audit"
$Password    = 'ReplaceWithStrongPassword!'     # Ensure it meets SSO complexity rules
$Description = "Read-only service account for VCF 9.1.1 readiness audits"
$RoleName = "VCF9-Readiness-Auditor"

# 1. Connect to VCSA with an SSO Administrator account
$Cred = Get-Credential -Username $AdminUser -Message "Enter vCenter credentials:"
Connect-VIServer -Server $VCSA -Credential $Cred -ErrorAction Stop

# 2. Define the minimum required read/ESXCLI query privileges
# Base Read-Only system privileges + Host Configuration query privileges required for Get-EsxCli -V2
$ValidPrivileges = Get-VIPrivilege | Where-Object {
    $_.Id -in @(
        "System.Anonymous",
        "System.View",
        "System.Read",
        "Global.Settings",
        "Host.Config.AdvancedConfig",
        "Host.Config.Firmware",
        "Host.Config.Memory",
        "Host.Config.Network",
        "Host.Config.PciPassthru",
        "Host.Config.Settings",
        "Host.Config.Storage",
        "Host.Config.SystemManagement"
    )
}

# 3. Create the custom read-only ESXCLI audit role
New-VIRole -Name "VCF9-Readiness-Auditor" -Privilege $ValidPrivileges
Disconnect-VIServer $VCSA -confirm:$false

# 4. Create a local vSphere SSO service account (or use an existing AD/LDAP service account)
# Connect to SSO Admin Server (required for *-Sso* cmdlets)
Connect-SsoAdminServer -Server $VCSA -Credential $Cred

# Create New Account

$Output = New-SsoPersonUser `
-UserName $UserAccount `
-Password $Password `
-FirstName $FirstName `
-LastName $LastName `
-Description $Description `
-Verbose

Write-Output $Output

# Verify creation
If ($Output.Name -NotMatch $UserAccount){
	Write-Error "Useraccount was not successfully created" -ErrorAction Stop
}Else{
	Write-Host "User Account Successfully Created" -ForegroundColor Green
	Disconnect-SsoAdminServer -Server $VCSA
}

# 5. Assign the role at the vCenter Root Folder and propagate to all Datacenters, Clusters, and ESXi Hosts
# Connect to vCenter (Global/Inventory permissions use Connect-VIServer, not Connect-SsoAdminServer)
Connect-VIServer -Server $VCSA -Credential $Cred

# Define your target variables
$ADDomain = "vsphere.local"
$ObjectType = "User"

# Get the Role and Root Folder
$Role = Get-VIRole -Name $RoleName
$RootFolder = Get-Folder -NoRecursion

# Build and apply the permission natively via AuthorizationManager
$AuthMgr = Get-View AuthorizationManager
$Perm = New-Object VMware.Vim.Permission
$Perm.Entity = $RootFolder.ExtensionData.MoRef
$Perm.Principal = "$ADDomain\$Username"
$Perm.Group = ($ObjectType -eq "Group")
$Perm.Propagate = $true
$Perm.RoleId = $Role.Id
$AuthMgr.SetEntityPermissions($RootFolder.ExtensionData.MoRef, @($Perm))

# Confirm Data Center Permissions
$VIPermissionOutput = Get-VIPermission -Entity (Get-Folder -NoRecursion) |
Where-Object { $_.Principal -like "*$Username*" } 
Write-Output $VIPermissionOutput | Format-List
If($VIPermissionOutput.Principal -like "*$Username*" -And $VIPermissionOutput.Role -eq $RoleName) {
	Write-Host "Data Center Permissions Created Successfully" -ForegroundColor Green
	Disconnect-VIServer $VCSA -confirm:$false
}Else{
	Write-Host "Data Center Permissions Creation Failure" -ErrorAction Stop
}

```