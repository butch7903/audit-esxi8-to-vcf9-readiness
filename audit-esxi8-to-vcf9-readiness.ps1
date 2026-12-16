<#
.NOTES
	Created by:		Russell Hamker
	Date:			December 16, 2026
	Version:		4.1
	Twitter:		@butch7903
	GitHub:			https://github.com/butch7903

.SYNOPSIS
	Audits ESXi 8.x and ESX 9.x hosts for CPU compatibility, cluster hardware and datastore consistency (VMNICs, VMNIC connection states, vmhbas, OtherPCI devices, local drives, RAM, Fibre Channel VMFS, iSCSI VMFS, NFS, vSAN, and vVOL datastores), SMART drive health, boot media readiness, hardware drivers, firmware, BMC IP/FQDN, TPM module presence, boot/virtualization settings, and ESX 9.1.1 readiness with verified Broadcom KB reference links.

.DESCRIPTION
	Loads only the required VCF.PowerCLI sub-modules (VMware.VimAutomation.Core and VMware.VimAutomation.Storage) rather than the entire
	VCF.PowerCLI metapackage. Connects to a single ESXi/ESX host, a list of hosts, one or more vCenter Clusters, or all hosts managed by a VCSA.
	When iterating through clusters (-Cluster or -AllVCSAHosts), processes clusters in alphanumeric naming order, prints the cluster header first,
	and processes each VMHost in alphanumeric naming order with concise start/complete console messages per host.
	Processes both ESXi 8.x hosts (evaluating upgrade readiness to ESX 9.1.1) and ESX 9.x hosts (documenting v9.x and the exact version number
	while still capturing full hardware, CPU, SMART drive health (`healthy` / `nothealthy`), boot media device/transport type/capacity/OSDATA persistence,
	BIOS/BMC firmware, BMC IP/FQDN reverse DNS lookup, TPMModuleInstalled ($true/$false), VMNIC, Storage Adapter, OtherPCI device count,
	local drive, rounded-down RAM (GB), datastore counts (FiberChannelVMFSCount, iSCSIVMFSCount, NFSVMFSCount, vSANDatastoreCount, vVOLDatastoreCount),
	and VIB audit data).
	Documents VMNIC#_Connected ($true/$false) immediately after VMNIC#_Description for every VMNIC and validates across all hosts in a cluster
	that every peer has matching connection states for all VMNICs, alongside VMNIC count, vmhba count, OtherPCI device count, physical local drive count,
	rounded-down RAM (GB), and identical datastore counts across all five datastore types.
	Includes verified Broadcom KB HTTPS URLs whenever a 2nd Gen Intel Xeon Scalable / AMD EPYC Rome CPU requires HCL SKU verification (KB 318697),
	whenever vVOLDatastoreCount is >= 1 (KB 401070), or whenever a VIB/driver is flagged for removal prior to upgrading to ESX 9.1.1 (KB 391170, KB 314624, KB 425425, KB 394653),
	plus a single comma-separated summary column of all VIB names to remove immediately following TotalVIBsToUninstallBeforeESX911.
	Exports a consolidated CSV report into ESX9_Readiness_Reports where each host is strictly 1 line and dynamic host attributes
	(VMNICs, vmhbas, and VIBs) are expanded into separate columns per host:
	- Single host (-VMHost with 1 host): <Date_HH-mm>-<VMHostShortName>.csv
	- Multiple hosts, Cluster, or All VCSA Hosts: <Date_HH-mm>-<VCSAFQDN>.csv (1 row per host, normalized across all dynamic columns).

.EXAMPLE
	# Example 1 - Single ESXi 8.x or ESX 9.x Host (Outputs: .\ESX9_Readiness_Reports\yyyy-MM-dd_HH-mm-esxi01.csv)
	$Cred = Get-Credential -Username "root" -Message "Enter ESXi/ESX root credentials:"
	$Server = "esxi01.domain.local" # May be a Single ESXi/ESX VMHost or VCSA
	$VMHost = "esxi01.domain.local"
	./audit-esxi8-to-vcf9-readiness.ps1 `
	-Server $Server `
	-VMHost $VMHost `
	-Credential $Cred

.EXAMPLE
	# Example 2 - List of Hosts via vCenter (Outputs: .\ESX9_Readiness_Reports\yyyy-MM-dd_HH-mm-vcenter01.domain.local.csv)
	$Cred = Get-Credential -Username "administrator@vsphere.local" -Message "Enter vCenter credentials:"
	$VCSA = "vcenter01.domain.local"
	$HostList = @(
		"esxi01.domain.local",`
		"esxi02.domain.local",`
		"esxi03.domain.local"
	)
	./audit-esxi8-to-vcf9-readiness.ps1 `
	-Server $VCSA `
	-VMHost $HostList `
	-Credential $Cred

.EXAMPLE
	# Example 3 - Cluster(s) via vCenter in Alphanumeric Order (Outputs: .\ESX9_Readiness_Reports\yyyy-MM-dd_HH-mm-vcenter01.domain.local.csv)
	$Cred = Get-Credential -Username "administrator@vsphere.local" -Message "Enter vCenter credentials:"
	$VCSA = "vcenter01.domain.local" # VCSA Only
	$Cluster = "MGMT-CL01"
	./audit-esxi8-to-vcf9-readiness.ps1 `
	-Server $VCSA `
	-Cluster $Cluster `
	-Credential $Cred

.EXAMPLE
	# Example 4 - All Hosts Connected to a VCSA (Clusters & Hosts in Alphanumeric Order) (Outputs: .\ESX9_Readiness_Reports\yyyy-MM-dd_HH-mm-vcenter01.domain.local.csv)
	$Cred = Get-Credential -Username "administrator@vsphere.local" -Message "Enter vCenter credentials:"
	$VCSA = "vcenter01.domain.local"
	./audit-esxi8-to-vcf9-readiness.ps1 `
	-Server $VCSA `
	-AllVCSAHosts `
	-Credential $Cred
#>

[CmdletBinding(DefaultParameterSetName = 'AllHosts')]
param(
	[Parameter(Mandatory = $true)]
	[String]$Server,

	[Parameter(Mandatory = $true, ParameterSetName = 'ByHost')]
	[String[]]$VMHost,

	[Parameter(Mandatory = $true, ParameterSetName = 'ByCluster')]
	[String[]]$Cluster,

	[Parameter(Mandatory = $false, ParameterSetName = 'AllHosts')]
	[Switch]$AllVCSAHosts,

	[Parameter(Mandatory = $true)]
	[System.Management.Automation.PSCredential]$Credential,

	[Parameter(Mandatory = $false)]
	[String]$OutputFolderName = "ESX9_Readiness_Reports",

	[Parameter(Mandatory = $false)]
	[Int]$ValidationTimeout = 30 # Default 30 minutes (30 retries x 60-second sleep)
)

# ==============================================================================
# IMPORT ONLY REQUIRED VCF.POWERCLI SUB-MODULES (AVOID FULL METAPACKAGE LOAD)
# ==============================================================================
$RequiredModules = @(
	"VMware.VimAutomation.Core",
	"VMware.VimAutomation.Storage"
)

ForEach ($Mod in $RequiredModules) {
	If (-not (Get-Module -Name $Mod)) {
		Import-Module -Name $Mod -ErrorAction Stop
	}
}

Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -Scope User -Confirm:$false | Out-Null

# Automatically create the output directory inside the folder the script is run from
$ScriptRunLocation = if ($PSScriptRoot) { $PSScriptRoot } Else { (Get-Location).Path }
$OutputDirectory = Join-Path -Path $ScriptRunLocation -ChildPath $OutputFolderName

If (-not (Test-Path -Path $OutputDirectory)) {
	New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
	Write-Host "Created output directory: $OutputDirectory" -ForegroundColor Green
}

# Disconnect any lingering VI sessions
Write-Host "Disconnecting from any open VMware sessions..."
Try {
	Disconnect-VIServer * -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
} Catch {
	Write-Host "No open VMware sessions found."
}

# ==============================================================================
# CONNECT TO SERVER WITH IMMEDIATE CREDENTIAL VALIDATION
# ==============================================================================
$Count = 0
Do {
	Write-Host "Connecting to Server - $Server (Attempt $($Count + 1) of $ValidationTimeout)"
	$ConnectError = $null
	Try {
		$VIServer = Connect-VIServer -Server $Server -Credential $Credential -ErrorAction Stop
	} Catch {
		$ConnectError = $_
		$ErrMsg = "$($_.Exception.Message) $($_.Exception.InnerException.Message)"

		If (
			$_.Exception -is [VMware.VimAutomation.ViCore.Types.V1.ErrorHandling.InvalidLogin] -or
			$ErrMsg -match "Cannot complete login due to an incorrect user name or password|InvalidLogin|incorrect user name or password|invalid credentials|Authentication failed|Permission to perform this operation was denied"
		) {
			Write-Error "CREDENTIAL ERROR: Authentication failed for user '$($Credential.UserName)' on '$Server'. Verify username and password and re-run. ($($_.Exception.Message))" -ErrorAction Stop
		}
	}

	If (-not $VIServer.Name) {
		$Count++
		If ($Count -lt $ValidationTimeout) {
			Write-Host "Could NOT reach $Server ($($ConnectError.Exception.Message)). Waiting 60 seconds ($($ValidationTimeout - $Count) minutes remaining)..." -ForegroundColor Yellow
			Start-Sleep -Seconds 60
		}
	}
} Until ($VIServer.Name -or $Count -ge $ValidationTimeout)

If (-not $VIServer.Name) {
	Write-Error "Could not connect to $Server after $ValidationTimeout minutes. Check network and DNS resolution." -ErrorAction Stop
}
Write-Host "Successfully connected to $Server ($($VIServer.ProductLine))" -ForegroundColor Green

# ==============================================================================
# RESOLVE TARGET INVENTORY (ALPHANUMERIC CLUSTER & VMHOST ORDERING)
# ==============================================================================
$AuditWorkItems = @()
$IsSingleHostRun = $false

Switch ($PSCmdlet.ParameterSetName) {
	'ByCluster' {
		$MatchedClusters = @()
		ForEach ($ClusterPattern in $Cluster) {
			$FoundClusters = @(Get-Cluster -Name $ClusterPattern -ErrorAction SilentlyContinue)
			If ($FoundClusters.Count -gt 0) {
				$MatchedClusters += $FoundClusters
			} Else {
				Write-Warning "Cluster '$ClusterPattern' not found on $Server. Skipping."
			}
		}

		$SortedClusters = $MatchedClusters | Sort-Object -Property Name -Unique
		ForEach ($ClObj in $SortedClusters) {
			$ClusterHostsSorted = @($ClObj | Get-VMHost | Sort-Object -Property Name)
			ForEach ($HObj in $ClusterHostsSorted) {
				$AuditWorkItems += [PSCustomObject]@{
					ClusterHeader = $ClObj.Name
					HostObject    = $HObj
				}
			}
		}
	}
	'ByHost' {
		If ($VMHost.Count -eq 1) {
			$IsSingleHostRun = $true
		}
		ForEach ($H in ($VMHost | Sort-Object)) {
			$Found = Get-VMHost -Name $H -ErrorAction SilentlyContinue
			If ($Found) {
				$AuditWorkItems += [PSCustomObject]@{
					ClusterHeader = $null
					HostObject    = $Found
				}
			} Else {
				Write-Warning "Host '$H' not found on $Server. Skipping."
			}
		}
	}
	'AllHosts' {
		$AllClustersSorted = @(Get-Cluster -ErrorAction SilentlyContinue | Sort-Object -Property Name)
		$ClusteredHostIds = @{}

		ForEach ($ClObj in $AllClustersSorted) {
			$ClusterHostsSorted = @($ClObj | Get-VMHost | Sort-Object -Property Name)
			ForEach ($HObj in $ClusterHostsSorted) {
				$AuditWorkItems += [PSCustomObject]@{
					ClusterHeader = $ClObj.Name
					HostObject    = $HObj
				}
				$ClusteredHostIds[$HObj.Id] = $true
			}
		}

		$StandaloneHostsSorted = @(Get-VMHost | Where-Object { -not $ClusteredHostIds.ContainsKey($_.Id) } | Sort-Object -Property Name)
		ForEach ($HObj in $StandaloneHostsSorted) {
			$AuditWorkItems += [PSCustomObject]@{
				ClusterHeader = "Standalone (Not in Cluster)"
				HostObject    = $HObj
			}
		}
	}
}

If ($AuditWorkItems.Count -eq 0) {
	Disconnect-VIServer -Server $VIServer -Confirm:$false | Out-Null
	Write-Error "No hosts were found on $Server matching the target criteria. Exiting." -ErrorAction Stop
}

# ==============================================================================
# ESX 9.1.1 COMPATIBILITY, BLOCKLIST & VERIFIED BROADCOM KB DEFINITIONS
# ==============================================================================
# Verified Broadcom KB & Compatibility Reference URLs
$KB_CPU_HCL_ESX9         = "https://knowledge.broadcom.com/external/article/318697" # CPU Support Deprecation and Discontinuation in VCF Releases (Broadcom Compatibility Guide: https://compatibilityguide.broadcom.com/)
$KB_VIB_BLOCKED_DRIVERS  = "https://knowledge.broadcom.com/external/article/391170" # Deprecated and Unsupported Devices / Drivers in ESX 9.0 / 9.1
$KB_VIB_OEM_3RDPARTY     = "https://knowledge.broadcom.com/external/article/314624" # ESXi Fails Upgrade Pre-Check in SDDC Manager with "Host contains third-party VIBs"
$KB_VIB_ESX9_DEP_ERROR   = "https://knowledge.broadcom.com/external/article/425425" # Upgrade ESXi 8.x to 9.x Failed with DependencyError (Legacy OEM/3rd-Party VIBs)
$KB_VIB_REMOVAL_HOWTO    = "https://knowledge.broadcom.com/external/article/394653" # Host Not Compatible with vLCM Image / Removing Unwanted Third-Party VIBs via esxcli
$KB_BOOT_MEDIA_SD_USB    = "https://knowledge.broadcom.com/external/article/317631" # SD Card / USB Boot Device Revised Guidance & Persistent OSDATA Requirements
$KB_VVOL_DEPRECATION     = "https://knowledge.broadcom.com/external/article/401070" # Deprecation of VMware vSphere Virtual Volumes (vVols) in VCF 9.0 and Removal in VCF/ESX 9.1

# Unsupported / Discontinued CPU Families for ESX 9.0 / 9.1.1
$ESX911UnsupportedCPUPatterns = @(
	'Xeon\(R\) CPU E5-', 'Xeon\(R\) CPU E7-', 'Xeon\(R\) CPU E3-',      # Pre-Scalable Intel Xeon v1-v6
	'Xeon\(R\) (Platinum|Gold|Silver|Bronze) (81|61|51|41|31)\d{2}',     # Intel Xeon Scalable Gen 1 (Skylake-SP)
	'Xeon\(R\) W-21\d{2}', 'Xeon\(R\) D-15\d{2}', 'Xeon\(R\) D-21\d{2}',# Skylake-W / Broadwell-DE / Skylake-D
	'EPYC 7\d{2}1',                                                     # AMD EPYC 1st Gen (Naples)
	'Opteron'                                                           # Legacy AMD Opteron
)

$ESX911BlockedDrivers = @(
	'bnx2', 'bnx2x', 'cnic', 'tg3',              # Legacy Broadcom 1G/10G (replaced by ntg3 / bnxtnet)
	'igb', 'ixgbe', 'i40e', 'e1000', 'e1000e',   # Legacy vmklinux Intel drivers (replaced by igbn, ixgben, i40en, ne1000)
	'qlcnic', 'qla2xxx', 'qla4xxx', 'qlge',      # Legacy QLogic drivers (replaced by qlnativefc / qedentv / qedf)
	'lpfc820', 'be2net', 'be2iscsi',             # Legacy Emulex drivers (replaced by lpfc / elxnet)
	'megaraid_sas', 'megaraid_mbox', 'mpt2sas',  # Legacy LSI/Broadcom RAID (replaced by lsi_mr3 / lsi_msgpt3 / lsi_msgpt35)
	'aacraid', 'hpsa', 'hpvsa',                  # Legacy Adaptec & HP Smart Array (replaced by smartpqi)
	'mlx4_en', 'mlx4_core', 'nmlx4_en',          # ConnectX-3 / legacy Mellanox drivers deprecated in ESX 9.x (ConnectX-5+ / nmlx5_core required)
	'vmklinux', 'vmklinux_9'                     # Legacy vmklinux compatibility layer completely removed
)

$ESX911UninstallVIBPatterns = @(
	'dell-openmanage', 'openmanage', 'ism', 'dellism', 'dcism', # Dell OMSA / iDRAC Service Module
	'amsd', 'amshelpr', 'ssacli', 'sut',                        # HPE Agentless Management / Smart Storage Admin / SUM tools
	'elxmgmt', 'ocmanager', 'hbacmd',                           # Emulex OneCommand / HBA management VIBs
	'qlogic-fchba', 'qaucli', 'qcc',                            # QLogic Converged Console / CLI VIBs
	'perccli', 'storcli', 'lsi-provider',                       # Legacy RAID CIM providers / CLI VIBs
	'cisco-vem', 'nsx-vswitch', 'nsxv',                         # Legacy Cisco VEM / NSX-V VIBs
	'net-mst', 'nmst', 'mft',                                   # Mellanox Firmware Tools (MFT) out-of-band VIBs
	'epsec-mux', 'vsep', 'deepsecurity'                         # Legacy Guest Introspection / NSX-V endpoint VIBs
)

$ESX911UnsupportedDevicePatterns = @(
	'ConnectX-3', 'ConnectX-4 Lx', '82599', '82576', 'I350',
	'PERC H730', 'PERC H330', 'HBA330', 'Smart Array P440', 'Smart Array P840',
	'QLE256', 'QLE267', 'LPe1200', 'LPe1600', 'BOSS-S1'
)

Function Get-ESX911Compatibility {
	param(
		[String]$DriverName,
		[String]$DeviceDescription,
		[Array]$VIBCollection,
		[Boolean]$IsAlreadyESX9 = $false,
		[String]$HostVersion = ""
	)

	$MatchedVIB = $VIBCollection | Where-Object { $_.Name -eq $DriverName -or $_.Name -eq ($DriverName -replace "_", "-") } | Select-Object -First 1
	$VIBDisplay = if ($MatchedVIB) { "$($MatchedVIB.Name) ($($MatchedVIB.Version))" } Else { "$DriverName (Built-in / Native)" }
	$Status = "Yes"
	$Notes = @()

	If ($ESX911BlockedDrivers -contains $DriverName -or ($MatchedVIB -and $ESX911BlockedDrivers -contains $MatchedVIB.Name)) {
		$Status = "No"
		$Notes += "Driver '$DriverName' is deprecated/removed in ESX 9.1.1 (KB: $KB_VIB_BLOCKED_DRIVERS)"
	}

	ForEach ($Pattern in $ESX911UnsupportedDevicePatterns) {
		If ($DeviceDescription -match $Pattern) {
			$Status = "No"
			$Notes += "Hardware '$DeviceDescription' is deprecated on ESX 9.1.1 HCL (KB: $KB_VIB_BLOCKED_DRIVERS)"
		}
	}

	If ($MatchedVIB) {
		If ($MatchedVIB.AcceptanceLevel -eq "CommunitySupported") {
			$Status = "No"
			$Notes += "CommunitySupported VIB is blocked in ESX 9.1.1 (KB: $KB_VIB_OEM_3RDPARTY | $KB_VIB_ESX9_DEP_ERROR)"
		} ElseIf ($MatchedVIB.Vendor -notmatch "^VMware|^VMW|^Broadcom") {
			If ($IsAlreadyESX9) {
				$Notes += "3rd-party VIB ($($MatchedVIB.Vendor)) active on ESX $HostVersion - verify 9.1.1 async depot match if patching (KB: $KB_VIB_OEM_3RDPARTY | $KB_VIB_REMOVAL_HOWTO)"
			} Else {
				If ($Status -eq "Yes") { $Status = "Verify / Async VIB Required" }
				$Notes += "3rd-party VIB ($($MatchedVIB.Vendor)) requires ESX 9.1.1 compatible version (KB: $KB_VIB_OEM_3RDPARTY | $KB_VIB_ESX9_DEP_ERROR)"
			}
		}
	}

	If ($Notes.Count -gt 0) {
		$Assessment = "$Status - $($Notes -join '; ')"
	} ElseIf ($IsAlreadyESX9) {
		$Assessment = "Yes - Running on ESX $HostVersion (9.x)"
	} Else {
		$Assessment = "Yes - Supported in-box / VCF 9.1.1"
	}

	return [PSCustomObject]@{
		MatchedVIB       = $MatchedVIB
		VIBDisplay       = $VIBDisplay
		SupportedStatus  = $Status
		AssessmentDetail = $Assessment
	}
}

# Helper Function to Classify Mounted Datastores per Host (Fibre Channel VMFS, iSCSI VMFS, NFS, vSAN, vVOL)
Function Get-HostDatastoreCounts {
	param(
		[Parameter(Mandatory = $true)]
		[VMware.VimAutomation.ViCore.Types.V1.Inventory.VMHost]$HostObject,
		$EsxCliObj = $null
	)

	$FcVmfsCnt    = 0
	$IscsiVmfsCnt = 0
	$NfsCnt       = 0
	$VsanCnt      = 0
	$VvolCnt      = 0

	Try {
		# Build lookup of Fibre Channel vs iSCSI backing LUNs/extents on this host
		$FcDeviceMap    = @{}
		$IscsiDeviceMap = @{}

		If ($null -ne $EsxCliObj) {
			Try {
				$CoreDevs = @($EsxCliObj.storage.core.device.list.Invoke())
				ForEach ($D in $CoreDevs) {
					If ($D.Transport -match "^fc$|^fcoe$") {
						$FcDeviceMap[$D.Device] = $true
					} ElseIf ($D.Transport -match "^iscsi$") {
						$IscsiDeviceMap[$D.Device] = $true
					}
				}
			} Catch {}
		}

		If ($FcDeviceMap.Count -eq 0 -and $IscsiDeviceMap.Count -eq 0) {
			Try {
				$HostHbas = @($HostObject.ExtensionData.Config.StorageDevice.HostBusAdapter)
				$FcHbaKeys    = @($HostHbas | Where-Object { $_ -is [VMware.Vim.HostFibreChannelHba] -or $_ -is [VMware.Vim.HostFibreChannelOverEthernetHba] } | Select-Object -ExpandProperty Key)
				$IscsiHbaKeys = @($HostHbas | Where-Object { $_ -is [VMware.Vim.HostInternetScsiHba] } | Select-Object -ExpandProperty Key)

				$ScsiLuns = @($HostObject.ExtensionData.Config.StorageDevice.ScsiLun)
				$MultipathLuns = @($HostObject.ExtensionData.Config.StorageDevice.MultipathInfo.Lun)
				ForEach ($MpLun in $MultipathLuns) {
					$MatchedScsi = $ScsiLuns | Where-Object { $_.Key -eq $MpLun.Lun } | Select-Object -First 1
					If ($MatchedScsi) {
						$AdapterKeys = @($MpLun.Path | Select-Object -ExpandProperty Adapter)
						If ($AdapterKeys | Where-Object { $FcHbaKeys -contains $_ }) {
							$FcDeviceMap[$MatchedScsi.CanonicalName] = $true
						} ElseIf ($AdapterKeys | Where-Object { $IscsiHbaKeys -contains $_ }) {
							$IscsiDeviceMap[$MatchedScsi.CanonicalName] = $true
						}
					}
				}
			} Catch {}
		}

		$Datastores = @($HostObject | Get-Datastore -ErrorAction SilentlyContinue)
		ForEach ($DS in $Datastores) {
			$DsType = [String]$DS.Type
			Switch -Regex ($DsType) {
				"^NFS" {
					$NfsCnt++
				}
				"^vsan$" {
					$VsanCnt++
				}
				"^VVOL$" {
					$VvolCnt++
				}
				"^VMFS$" {
					$Extents = @($DS.ExtensionData.Info.Vmfs.Extent)
					$IsFc    = $false
					$IsIscsi = $false
					ForEach ($Ext in $Extents) {
						If ($FcDeviceMap.ContainsKey($Ext.DiskName)) {
							$IsFc = $true
						}
						If ($IscsiDeviceMap.ContainsKey($Ext.DiskName)) {
							$IsIscsi = $true
						}
					}
					If ($IsFc) {
						$FcVmfsCnt++
					} ElseIf ($IsIscsi) {
						$IscsiVmfsCnt++
					}
				}
			}
		}
	} Catch {}

	return [PSCustomObject]@{
		FiberChannelVMFSCount = $FcVmfsCnt
		iSCSIVMFSCount        = $IscsiVmfsCnt
		NFSVMFSCount          = $NfsCnt
		vSANDatastoreCount    = $VsanCnt
		vVOLDatastoreCount    = $VvolCnt
	}
}

Function Get-HostHardwareCounts {
	param(
		[Parameter(Mandatory = $true)]
		[VMware.VimAutomation.ViCore.Types.V1.Inventory.VMHost]$HostObject
	)

	$VmnicCnt        = 0
	$VmnicConnStates = [ordered]@{}
	$VmhbaCnt        = 0
	$OtherPciCnt     = 0
	$DriveCnt        = 0
	$RamGB           = [int][Math]::Floor($HostObject.MemoryTotalGB)
	$DsCounts        = [PSCustomObject]@{
		FiberChannelVMFSCount = 0
		iSCSIVMFSCount        = 0
		NFSVMFSCount          = 0
		vSANDatastoreCount    = 0
		vVOLDatastoreCount    = 0
	}

	If ($HostObject.ConnectionState -eq "Connected") {
		$Cli = $null
		Try {
			$Cli = Get-EsxCli -VMHost $HostObject -V2 -ErrorAction Stop
			$Nics = @($Cli.network.nic.list.Invoke() | Sort-Object { [int]($_.Name -replace '\D+', '') }, Name)
			$Adapters = @($Cli.storage.core.adapter.list.Invoke())
			$VmnicCnt = $Nics.Count
			$VmhbaCnt = $Adapters.Count

			ForEach ($N in $Nics) {
				$VmnicConnStates[$N.Name.ToUpper()] = ($N.LinkStatus -eq "Up")
			}

			$MappedAddresses = @{}
			ForEach ($N in $Nics) {
				If ($N.PCIDevice) { $MappedAddresses[$N.PCIDevice] = $true }
			}
			$Hbas = @($HostObject | Get-VMHostHba)
			ForEach ($H in $Hbas) {
				If ($H.Pci) { $MappedAddresses[$H.Pci] = $true }
			}

			$AllPci = @($Cli.hardware.pci.list.Invoke())
			$OtherPciList = $AllPci | Where-Object {
				-not $MappedAddresses.ContainsKey($_.Address) -and
				-not ($_.DeviceClassName -match "Bridge|System peripheral|PIC|Timer|DMA|Serial bus" -and [string]::IsNullOrWhiteSpace($_.ModuleName))
			}
			$OtherPciCnt = @($OtherPciList).Count

			$CoreDevs = $Cli.storage.core.device.list.Invoke() | Where-Object {
				$_.DeviceType -eq "Direct-Access" -and
				($_.IsLocal -eq $true -or $_.IsLocal -eq "true") -and
				$_.Model -notmatch "Virtual|CD-ROM|DVD|iDRAC"
			}
			$DriveCnt = @($CoreDevs).Count
		} Catch {
			$Pnics = @($HostObject.ExtensionData.Config.Network.Pnic | Sort-Object { [int]($_.Device -replace '\D+', '') }, Device)
			$VmnicCnt = $Pnics.Count
			ForEach ($P in $Pnics) {
				$VmnicConnStates[$P.Device.ToUpper()] = ($null -ne $P.LinkSpeed -and $P.LinkSpeed.SpeedMb -gt 0)
			}
			$VmhbaCnt = @($HostObject.ExtensionData.Config.StorageDevice.HostBusAdapter).Count
			$DriveCnt = @($HostObject.ExtensionData.Config.StorageDevice.ScsiLun | Where-Object { $_.DeviceType -eq "disk" -and $_.LocalDisk -eq $true }).Count
		}

		$DsCounts = Get-HostDatastoreCounts -HostObject $HostObject -EsxCliObj $Cli
	}

	return [PSCustomObject]@{
		HostName              = $HostObject.Name
		ConnectionState       = [String]$HostObject.ConnectionState
		VMNICCount            = $VmnicCnt
		VMNICStates           = $VmnicConnStates
		VMHBACount            = $VmhbaCnt
		OtherPCICount         = $OtherPciCnt
		LocalDriveCount       = $DriveCnt
		RAMTotalGB            = $RamGB
		FiberChannelVMFSCount = $DsCounts.FiberChannelVMFSCount
		iSCSIVMFSCount        = $DsCounts.iSCSIVMFSCount
		NFSVMFSCount          = $DsCounts.NFSVMFSCount
		vSANDatastoreCount    = $DsCounts.vSANDatastoreCount
		vVOLDatastoreCount    = $DsCounts.vVOLDatastoreCount
	}
}

# Helper Function to Evaluate SMART Health Across All Local Drives
# Outputs "nothealthy" if 1 or more drives report a failing/degraded SMART state or wearout exhaustion; otherwise outputs "healthy".
Function Get-HostSmartWearStatus {
	param(
		[Parameter(Mandatory = $true)]
		$EsxCliObj,
		[Parameter(Mandatory = $true)]
		[Array]$LocalDevices
	)

	If ($LocalDevices.Count -eq 0) {
		return "healthy"
	}

	$NvmeHbaList = @()
	Try {
		$NvmeHbaList = @($EsxCliObj.nvme.device.list.Invoke())
	} Catch {}

	ForEach ($Dev in $LocalDevices) {
		$DevId = $Dev.Device

		# 1. Check standard ESXCLI SMART parameters
		Try {
			$SmartArgs = $EsxCliObj.storage.core.device.smart.get.CreateArgs()
			$SmartArgs.devicename = $DevId
			$SmartRows = @($EsxCliObj.storage.core.device.smart.get.Invoke($SmartArgs))

			ForEach ($SRow in $SmartRows) {
				$ParamName = [string]$SRow.Parameter
				$ParamVal  = [string]$SRow.Value

				If ($ParamName -match "Health Status") {
					If ($ParamVal -notmatch "^(OK|Healthy|Good|Passed|N/A)$" -and -not [string]::IsNullOrWhiteSpace($ParamVal)) {
						return "nothealthy"
					}
				}
				If ($ParamName -match "Media Wearout Indicator|Wear Leveling") {
					If ($ParamVal -match '(\d+)' -and [int]$Matches[1] -le 10) {
						return "nothealthy"
					}
				}
				If ($ParamName -match "Available Reserved Space|Spare") {
					If ($ParamVal -match '(\d+)' -and [int]$Matches[1] -le 10) {
						return "nothealthy"
					}
				}
			}
		} Catch {}

		# 2. Check NVMe SMART log critical warning & endurance thresholds
		$MatchedNvme = $NvmeHbaList | Where-Object { $DevId -match [regex]::Escape($_.HbaName) -or $Dev.DisplayName -match [regex]::Escape($_.HbaName) } | Select-Object -First 1
		If ($MatchedNvme) {
			Try {
				$NvmeSmartArgs = $EsxCliObj.nvme.device.smart.get.CreateArgs()
				$NvmeSmartArgs.adapter = $MatchedNvme.HbaName
				$NvmeSmart = $EsxCliObj.nvme.device.smart.get.Invoke($NvmeSmartArgs)
				If ($null -ne $NvmeSmart) {
					If ($null -ne $NvmeSmart.CriticalWarning -and [string]$NvmeSmart.CriticalWarning -match '(\d+)' -and [int]$Matches[1] -gt 0) {
						return "nothealthy"
					}
					If ($null -ne $NvmeSmart.PercentageUsed -and [string]$NvmeSmart.PercentageUsed -match '(\d+)' -and [int]$Matches[1] -ge 90) {
						return "nothealthy"
					}
					If ($null -ne $NvmeSmart.AvailableSpare -and [string]$NvmeSmart.AvailableSpare -match '(\d+)' -and [int]$Matches[1] -le 10) {
						return "nothealthy"
					}
				}
			} Catch {}
		}
	}

	return "healthy"
}

# Helper Function to Correlate Boot Drive via ($CoreDevices | Where-Object {$_.IsBootDevice -eq $true})
# and Resolve Transport Type (USB, SAS, SATA, Fibre Channel, NVMe, iSCSI, SD/Flash, BOSS), Capacity & OSDATA Persistence
Function Get-HostBootMediaDetails {
	param(
		[Parameter(Mandatory = $true)]
		$EsxCliObj,
		[Parameter(Mandatory = $true)]
		$HostViewObj,
		[Parameter(Mandatory = $true)]
		[Array]$CoreDevices,
		[Array]$StorageAdapters = @()
	)

	$BootMediaDevice      = "Unknown"
	$BootMediaType        = "Unknown"
	$BootMediaCapacity    = "Unknown"
	$BootMediaPersistence = "Unknown"
	$BootDeviceId         = $null

	# 1. Primary Correlation: Locate the boot drive directly via IsBootDevice -eq $true
	$BootCoreDev = @($CoreDevices | Where-Object { $_.IsBootDevice -eq $true -or [string]$_.IsBootDevice -eq "true" }) | Select-Object -First 1

	# Fallback only if IsBootDevice is not populated on legacy builds
	$Filesystems = @()
	Try {
		$Filesystems = @($EsxCliObj.storage.filesystem.list.Invoke())
	} Catch {}

	If (-not $BootCoreDev) {
		Try {
			$BootInfo = $EsxCliObj.system.boot.device.get.Invoke()
			If ($BootInfo -and $BootInfo.BootFilesystemUUID -and $BootInfo.BootNIC) {
				$BootMediaDevice = $BootInfo.BootNIC
				$BootMediaType   = "PXE / Network Boot ($($BootInfo.BootNIC))"
			}
			$RawBootDev = if ($BootInfo.BootDevice) { [string]$BootInfo.BootDevice } elseif ($BootInfo.StaticallyConfiguredBootDevice) { [string]$BootInfo.StaticallyConfiguredBootDevice } else { "" }
			If ($RawBootDev -match '((?:naa|eui|t10|mpx)\.[a-zA-Z0-9_\.\-:]+)') {
				$BootDeviceId = $Matches[1]
			}
		} Catch {}

		If (-not $BootDeviceId -and $Filesystems.Count -gt 0) {
			$BootFs = $Filesystems | Where-Object { $_.VolumeName -match "^BOOTBANK|^OSDATA" -or $_.MountPoint -match "^/bootbank|^/vmfs/volumes/.*OSDATA" } | Select-Object -First 1
			If ($BootFs -and $BootFs.Device -match '((?:naa|eui|t10|mpx)\.[a-zA-Z0-9_\.\-:]+)') {
				$BootDeviceId = $Matches[1]
			}
		}

		If ($BootDeviceId) {
			$BootCoreDev = $CoreDevices | Where-Object { $_.Device -eq $BootDeviceId } | Select-Object -First 1
		}
	}

	# 2. Correlate Backing Storage Adapter (vmhba) & Path Info to Pinpoint Exact Bus/Transport (USB, SAS, SATA, Fibre Channel, NVMe, iSCSI, etc.)
	If ($BootCoreDev) {
		$BootDeviceId    = $BootCoreDev.Device.Trim()
		$BootMediaDevice = $BootDeviceId

		$DevModel       = ([string]$BootCoreDev.Model).Trim()
		$DevVendor      = ([string]$BootCoreDev.Vendor).Trim()
		$DevTransport   = ([string]$BootCoreDev.Transport).Trim()
		$DevIsUsb       = ($BootCoreDev.IsUSB -eq $true -or [string]$BootCoreDev.IsUSB -eq "true")
		$DevIsSsd       = ($BootCoreDev.IsSSD -eq $true -or [string]$BootCoreDev.IsSSD -eq "true")
		$DevIsLocal     = ($BootCoreDev.IsLocal -eq $true -or [string]$BootCoreDev.IsLocal -eq "true")
		$DevIsSas       = ($BootCoreDev.IsSAS -eq $true -or [string]$BootCoreDev.IsSAS -eq "true")

		# Check storage paths for this device to get the exact vmhba adapter name and driver
		$MatchedAdapter = $null
		$MatchedPath    = $null
		Try {
			$PathArgs = $EsxCliObj.storage.core.path.list.CreateArgs()
			$PathArgs.device = $BootDeviceId
			$MatchedPath = @($EsxCliObj.storage.core.path.list.Invoke($PathArgs)) | Select-Object -First 1
			If ($MatchedPath -and $MatchedPath.Adapter) {
				$MatchedAdapter = $StorageAdapters | Where-Object { $_.HBAName -eq $MatchedPath.Adapter } | Select-Object -First 1
			}
		} Catch {}

		$AdapterName   = if ($MatchedPath -and $MatchedPath.Adapter) { $MatchedPath.Adapter } elseif ($BootDeviceId -match '^mpx\.(vmhba\d+):') { $Matches[1] } else { "" }
		$AdapterDriver = if ($MatchedAdapter -and $MatchedAdapter.Driver) { $MatchedAdapter.Driver } else { "" }
		$AdapterDesc   = if ($MatchedAdapter -and $MatchedAdapter.Description) { $MatchedAdapter.Description } else { "" }
		$MediaKind     = if ($DevIsSsd) { "SSD" } else { "HDD / Disk" }

		# Calculate Whole-Number Capacity in GB
		$SizeMB = 0
		If ($null -ne $BootCoreDev.Size) {
			Try { $SizeMB = [int64]($BootCoreDev.Size -replace '[^\d]', '') } Catch {}
		}
		If ($SizeMB -gt 0) {
			$CapGB = [int][Math]::Floor($SizeMB / 1024)
			$BootMediaCapacity = "${CapGB} GB"
		}

		# Classify Bus / Transport Type (USB, SD/Flash, Fibre Channel, iSCSI, FCoE, NVMe, BOSS, SAS, SATA, Local RAID)
		$BusLabel = "Unknown"
		If ($DevIsUsb -or $DevTransport -match "^usb$" -or $AdapterDriver -match "usb|vmkusb" -or $DevModel -match "SD|Flash|USB|IDSDM|Hypervisor|Ultra Fit") {
			If ($DevModel -match "SD|IDSDM" -or $DevVendor -match "SD") {
				$BusLabel = "SD Card / Flash (USB Bus)"
			} Else {
				$BusLabel = "USB Flash / USB Drive"
			}
		} ElseIf ($DevTransport -match "^fc$" -or $AdapterDesc -match "Fibre Channel" -or $AdapterDriver -match "qlnativefc|lpfc|qla2xxx|lpfc820") {
			$BusLabel = "Fibre Channel (SAN Boot - $MediaKind)"
		} ElseIf ($DevTransport -match "^fcoe$" -or $AdapterDesc -match "FCoE" -or $AdapterDriver -match "qedf|bnx2fc|fcoe") {
			$BusLabel = "FCoE (SAN Boot - $MediaKind)"
		} ElseIf ($DevTransport -match "^iscsi$" -or $AdapterDesc -match "iSCSI" -or $AdapterDriver -match "iscsi_vmk|qedi|bnx2i|be2iscsi") {
			$BusLabel = "iSCSI (Network Boot - $MediaKind)"
		} ElseIf ($DevModel -match "BOSS" -or $DevVendor -match "DELL.*BOSS" -or $AdapterDesc -match "BOSS") {
			$BusLabel = "BOSS M.2 Hardware RAID ($MediaKind)"
		} ElseIf ($DevTransport -match "^nvme$" -or $DevModel -match "NVMe" -or $AdapterDriver -match "nvme") {
			$BusLabel = "NVMe ($MediaKind)"
		} ElseIf ($DevTransport -match "^sata$" -or $AdapterDesc -match "AHCI|SATA" -or $AdapterDriver -match "vmw_ahci|ahci") {
			$BusLabel = "SATA ($MediaKind)"
		} ElseIf ($DevIsSas -or $DevTransport -match "^sas$" -or $AdapterDesc -match "SAS|HBA" -or $AdapterDriver -match "lsi_msgpt|smartpqi|mpt3sas") {
			$BusLabel = "SAS ($MediaKind)"
		} ElseIf ($DevTransport -match "parallel|raid|block" -or $AdapterDesc -match "PERC|Smart Array|MegaRAID|RAID" -or $AdapterDriver -match "lsi_mr3|megaraid|aacraid") {
			$BusLabel = "Local Hardware RAID ($MediaKind)"
		} ElseIf (-not [string]::IsNullOrWhiteSpace($DevTransport)) {
			$BusLabel = "$($DevTransport.ToUpper()) ($MediaKind)"
		} Else {
			$BusLabel = "Local Storage ($MediaKind)"
		}

		$AdapterTag = if ($AdapterName) { " via $AdapterName" } else { "" }
		$LocalityTag = if ($DevIsLocal) { "Local" } else { "Remote/SAN" }

		If ($BusLabel -match "^(SD Card|USB Flash)") {
			$BootMediaType = "$BusLabel$AdapterTag ($DevVendor $DevModel - Unsupported for ESX 9.x; KB: $KB_BOOT_MEDIA_SD_USB)".Trim()
		} Else {
			$BootMediaType = "$BusLabel [$LocalityTag]$AdapterTag ($DevVendor $DevModel)".Trim()
		}
	}

	# 3. Determine OSDATA / Scratch Persistence Status
	$OsDataFs = $Filesystems | Where-Object { $_.VolumeName -match "OSDATA" -or $_.MountPoint -match "OSDATA" } | Select-Object -First 1

	If ($BootMediaType -match "^(SD Card|USB Flash)") {
		$BootMediaPersistence = "Non-Persistent / Degraded (SD/USB Boot - Persistent OSDATA Disk Required for ESX 9.x; KB: $KB_BOOT_MEDIA_SD_USB)"
	} ElseIf ($OsDataFs) {
		$OsDataSizeGB = 0
		If ($null -ne $OsDataFs.Size) {
			Try { $OsDataSizeGB = [int][Math]::Floor(([int64]$OsDataFs.Size) / 1GB) } Catch {}
		}
		If ($OsDataFs.Device -match "mpx\.vmhba32|usb|sd" -or $OsDataSizeGB -lt 20) {
			$BootMediaPersistence = "Degraded / Undersized OSDATA (${OsDataSizeGB} GB on $($OsDataFs.Device))"
		} Else {
			$BootMediaPersistence = "Persistent (OSDATA ${OsDataSizeGB} GB on $($OsDataFs.Device))"
		}
	} ElseIf ($HostViewObj.Config.Option | Where-Object { $_.Key -eq "ScratchConfig.CurrentScratchLocation" -and $_.Value -match "^/tmp/scratch" }) {
		$BootMediaPersistence = "Non-Persistent (RAM-backed /tmp/scratch)"
	} ElseIf ($BootDeviceId) {
		$BootMediaPersistence = "Persistent ($BootDeviceId)"
	}

	return [PSCustomObject]@{
		BootMediaDevice      = $BootMediaDevice
		BootMediaType        = $BootMediaType
		BootMediaCapacity    = $BootMediaCapacity
		BootMediaPersistence = $BootMediaPersistence
	}
}

Function Format-SingleLineCsvValue {
	param([AllowNull()]$Value)
	If ($null -eq $Value) { return "" }
	return (([String]$Value) -replace "(`r`n|`r|`n)+", " " -replace "\s{2,}", " ").Trim()
}

$DateStamp = Get-Date -Format "yyyy-MM-dd_HH-mm"
$ClusterBaselineCache = @{}
$AllHostReports = @()
$CurrentClusterHeader = $null

# ==============================================================================
# AUDIT LOOP PER HOST (STRICTLY 1 ROW OBJECT PER HOST + CONCISE PROGRESS OUTPUT)
# ==============================================================================
ForEach ($Item in $AuditWorkItems) {
	$VMHostObj = $Item.HostObject

	# When iterating through clusters, output the Cluster name first whenever it changes
	If ($null -ne $Item.ClusterHeader -and $Item.ClusterHeader -ne $CurrentClusterHeader) {
		$CurrentClusterHeader = $Item.ClusterHeader
		Write-Host "Cluster: $CurrentClusterHeader" -ForegroundColor Cyan
	}

	Write-Host "  Starting: $($VMHostObj.Name)"

	# Check Cluster Membership early so it is documented even if host is disconnected
	$HostCluster = $VMHostObj | Get-Cluster -ErrorAction SilentlyContinue
	If ($HostCluster) {
		$PartOfCluster = "Yes"
		$ClusterName = $HostCluster.Name
	} Else {
		$PartOfCluster = "No"
		$ClusterName = "Standalone (Not in Cluster)"
	}

	# --------------------------------------------------------------------------
	# 1. Host Connection Status Check (Must be Connected to query ESXCLI)
	# --------------------------------------------------------------------------
	$ConnState = [String]$VMHostObj.ConnectionState
	If ($ConnState -ne "Connected") {
		$ConnNote = "Host '$($VMHostObj.Name)' is NOT connected to $Server (Current ConnectionState: $ConnState). Cannot query ESXCLI hardware/VIBs."
		$MajorBranchNote = if ($VMHostObj.Version -match "^9\.") { "v9.x ($($VMHostObj.Version))" } elseif ($VMHostObj.Version -match "^8\.") { "ESXi 8.x Host (Disconnected)" } else { "Unknown / Legacy Version (Disconnected)" }
		$DisconnStatus = "Unable to Audit - Host Not Connected to VCSA ($ConnState)"

		$DisconnectedProps = [ordered]@{
			ConnectionServer               = $Server
			HostName                       = $VMHostObj.Name
			HostConnectionState            = $ConnState
			HostConnectionAssessment       = $ConnNote
			PartOfCluster                  = $PartOfCluster
			ClusterName                    = $ClusterName
			ClusterHostCount               = if ($HostCluster) { ($HostCluster | Get-VMHost).Count } Else { 1 }
			HostVMNICCount                 = "Unknown (Disconnected)"
			HostVMHBACount                 = "Unknown (Disconnected)"
			HostOtherPCICount              = "Unknown (Disconnected)"
			HostLocalDriveCount            = "Unknown (Disconnected)"
			HostRAMTotalGB                 = [int][Math]::Floor($VMHostObj.MemoryTotalGB)
			FiberChannelVMFSCount          = "Unknown (Disconnected)"
			iSCSIVMFSCount                 = "Unknown (Disconnected)"
			NFSVMFSCount                   = "Unknown (Disconnected)"
			vSANDatastoreCount             = "Unknown (Disconnected)"
			vVOLDatastoreCount             = "Unknown (Disconnected)"
			vVOLDeprecationKB              = ""
			SmartWearMetrics               = "Unknown (Disconnected)"
			BootMediaDevice                = "Unknown (Disconnected)"
			BootMediaType                  = "Unknown (Disconnected)"
			BootMediaCapacity              = "Unknown (Disconnected)"
			BootMediaPersistence           = "Unknown (Disconnected)"
			ClusterHardwareCompliance      = if ($HostCluster) { "Non-Compliant - Host Disconnected ($ConnState)" } Else { "N/A (Standalone)" }
			ClusterNonComplianceFlags      = if ($HostCluster) { "Host Disconnected from Cluster" } Else { "None (Standalone)" }
			ESXiVersion                    = if ($VMHostObj.Version) { $VMHostObj.Version } Else { "Unknown (Disconnected)" }
			ESXiBuild                      = if ($VMHostObj.Build) { $VMHostObj.Build } Else { "Unknown (Disconnected)" }
			HostMajorBranchAssessment      = $MajorBranchNote
			ServerManufacturer             = if ($VMHostObj.Manufacturer) { $VMHostObj.Manufacturer } Else { "Unknown (Disconnected)" }
			ServerModel                    = if ($VMHostObj.Model) { $VMHostObj.Model } Else { "Unknown (Disconnected)" }
			OverallESX911ReadinessStatus   = $DisconnStatus
		}

		$AllHostReports += [PSCustomObject]$DisconnectedProps
		Write-Host "  Completed: $($VMHostObj.Name)" -ForegroundColor Yellow
		Continue
	}

	# --------------------------------------------------------------------------
	# 2. Check ESXi / ESX Major Version (Document v9.x + version and continue full audit; skip < 8.x)
	# --------------------------------------------------------------------------
	$IsESX9 = $false
	$HostVersionNote = ""

	If ($VMHostObj.Version -match "^9\.") {
		$IsESX9 = $true
		$HostVersionNote = "v9.x ($($VMHostObj.Version))"
	} ElseIf ($VMHostObj.Version -match "^8\.") {
		$IsESX9 = $false
		$HostVersionNote = "ESXi 8.x Host Detected (v$($VMHostObj.Version) Build $($VMHostObj.Build)) - Evaluating upgrade readiness for ESX 9.1.1."
	} Else {
		Write-Host "  Completed: $($VMHostObj.Name) (Skipped - v$($VMHostObj.Version))" -ForegroundColor DarkGray
		Continue
	}

	$esxcli = Get-EsxCli -VMHost $VMHostObj -V2
	$HostView = $VMHostObj | Get-View

	# 3. Check CPU Type & ESX 9.1.1 Processor Support (with Broadcom KB HTTPS URLs)
	# --------------------------------------------------------------------------
	$CPUModel = ($VMHostObj.ProcessorType -replace '\s+', ' ').Trim()
	$CPUSockets = $HostView.Hardware.CpuInfo.NumCpuPackages
	$CPUCores = $HostView.Hardware.CpuInfo.NumCpuCores
	$CPUSupportedByESX911 = "Yes"
	$CPUSupportNotes = if ($IsESX9) { "Running on ESX $($VMHostObj.Version) (9.x)" } Else { "Supported on ESX 9.1.1 HCL" }
	$CPUCompatibilityKB = ""

	ForEach ($CPUPattern in $ESX911UnsupportedCPUPatterns) {
		If ($CPUModel -match $CPUPattern) {
			$CPUSupportedByESX911 = "No"
			$CPUSupportNotes = "Discontinued CPU architecture in ESX 9.1.1 (matched: $CPUPattern) - See Broadcom KB: $KB_CPU_HCL_ESX9"
			$CPUCompatibilityKB = $KB_CPU_HCL_ESX9
			Break
		}
	}

	If ($CPUSupportedByESX911 -eq "Yes" -and ($CPUModel -match 'Xeon\(R\) (Platinum|Gold|Silver|Bronze) (82|62|52|42|32)\d{2}' -or $CPUModel -match 'EPYC 7\d{2}2')) {
		$CPUSupportedByESX911 = "Verify HCL"
		$CPUSupportNotes = "2nd Gen Scalable / EPYC Rome - verify exact server/CPU SKU on Broadcom Compatibility Guide for ESX 9.1.1 ($KB_CPU_HCL_ESX9)"
		$CPUCompatibilityKB = $KB_CPU_HCL_ESX9
	}

	# 4. Check TPM Module Presence, Secure Boot, Quick Boot, and Virtualization Mode
	# --------------------------------------------------------------------------
	$TPMModuleInstalled = $false
	Try {
		If ($HostView.Capability.TpmSupported -eq $true -or @($HostView.Runtime.TpmPcrValues).Count -gt 0) {
			$TPMModuleInstalled = $true
		}
	} Catch {}

	If (-not $TPMModuleInstalled) {
		Try {
			$TpmDeviceInfo = $esxcli.hardware.trustedboot.get.Invoke()
			If ($null -ne $TpmDeviceInfo -and ($TpmDeviceInfo.TpmPresent -eq $true -or [String]$TpmDeviceInfo.TpmPresent -eq "true")) {
				$TPMModuleInstalled = $true
			}
		} Catch {}
	}

	If (-not $TPMModuleInstalled) {
		Try {
			$SecSettings = $esxcli.system.settings.encryption.get.Invoke()
			If ($SecSettings.Mode -eq "TPM" -or $SecSettings.RequireExecutiveInstalled -eq $true) {
				$TPMModuleInstalled = $true
			}
		} Catch {}
	}

	# Secure Boot
	$SecureBootEnabled = "Unknown"
	Try {
		If (-not $SecSettings) {
			$SecSettings = $esxcli.system.settings.encryption.get.Invoke()
		}
		$SecureBootEnabled = [String]$SecSettings.RequireSecureBoot
	} Catch {
		Try {
			$BootInfo = $esxcli.system.boot.device.get.Invoke()
			$SecureBootEnabled = "Check UEFI / TPM"
		} Catch {}
	}

	$QuickBootEnabled = "Unknown"
	Try {
		$LoadInfo = $esxcli.system.settings.kernel.list.Invoke() | Where-Object { $_.Name -eq "quickBoot" -or $_.Name -eq "uefiQuickBoot" }
		If ($LoadInfo) {
			$QuickBootEnabled = ($LoadInfo | Select-Object -First 1).Configured
		} Else {
			$QBAdv = Get-AdvancedSetting -Entity $VMHostObj -Name "Misc.QuickBoot" -ErrorAction SilentlyContinue
			If ($QBAdv) {
				$QuickBootEnabled = [String]$QBAdv.Value
			} ElseIf ($null -ne $HostView.Runtime.BootTime) {
				$QuickBootEnabled = if ($HostView.Capability.QuickBootSupported) { "Supported (Default Enabled)" } else { "Not Supported by Hardware" }
			}
		}
	} Catch {
		$QuickBootEnabled = if ($HostView.Capability.QuickBootSupported) { "Supported" } else { "Not Supported" }
	}

	$VirtualizationModeEnabled = "Unknown"
	Try {
		$CpuInfo = $esxcli.hardware.cpu.global.get.Invoke()
		If ($CpuInfo.HVSupport -eq 3) {
			$VirtualizationModeEnabled = "True (Enabled in BIOS)"
		} ElseIf ($CpuInfo.HVSupport -eq 2) {
			$VirtualizationModeEnabled = "False (Supported by CPU, Disabled in BIOS)"
		} Else {
			$VirtualizationModeEnabled = "False (HVSupport Code: $($CpuInfo.HVSupport))"
		}
	} Catch {
		$VirtualizationModeEnabled = [String]$HostView.Config.Product.Name
	}

	# Host BIOS & BMC Info (Firmware, IP Address, and Reverse DNS FQDN Lookup)
	$BiosVersion = $VMHostObj.ExtensionData.Hardware.BiosInfo.BiosVersion
	If ([string]::IsNullOrWhiteSpace($BiosVersion)) { $BiosVersion = "Unknown" }

	$BMCFirmware  = "N/A"
	$BMCIPAddress = "N/A"
	$BMCFQDN      = ""
	Try {
		$IPMI = $esxcli.hardware.ipmi.bmc.get.Invoke()
		If (-not [string]::IsNullOrWhiteSpace($IPMI.BMCFirmwareVersion)) {
			$BMCFirmware = $IPMI.BMCFirmwareVersion
		}
		If (-not [string]::IsNullOrWhiteSpace($IPMI.IPv4Address) -and $IPMI.IPv4Address -ne "0.0.0.0") {
			$BMCIPAddress = $IPMI.IPv4Address.Trim()
			Try {
				$DnsResult = [System.Net.Dns]::GetHostEntry($BMCIPAddress)
				If ($DnsResult -and -not [string]::IsNullOrWhiteSpace($DnsResult.HostName) -and $DnsResult.HostName -ne $BMCIPAddress) {
					$BMCFQDN = $DnsResult.HostName.Trim()
				}
			} Catch {
				$BMCFQDN = ""
			}
		}
	} Catch {}

	# 5. Enumerate All Installed VIBs & Flag Mandatory Removals with Verified Broadcom KB URLs
	# --------------------------------------------------------------------------
	$AllVIBs = $esxcli.software.vib.list.Invoke()
	$VIBsToUninstallList = @()

	ForEach ($VIB in $AllVIBs) {
		$MustUninstall = $false
		$Reason = @()
		$VibKBLinks = [System.Collections.Generic.List[string]]::new()

		If ($ESX911BlockedDrivers -contains $VIB.Name) {
			$MustUninstall = $true
			$Reason += "Legacy/Deprecated Driver unsupported in ESX 9.1.1 (vmklinux/legacy driver removal required)"
			If (-not $VibKBLinks.Contains($KB_VIB_BLOCKED_DRIVERS)) { $VibKBLinks.Add($KB_VIB_BLOCKED_DRIVERS) }
			If (-not $VibKBLinks.Contains($KB_VIB_REMOVAL_HOWTO))   { $VibKBLinks.Add($KB_VIB_REMOVAL_HOWTO) }
		}

		ForEach ($Pattern in $ESX911UninstallVIBPatterns) {
			If ($VIB.Name -match $Pattern -or $VIB.ID -match $Pattern) {
				$MustUninstall = $true
				$Reason += if ($IsESX9) { "Legacy 3rd-Party/OEM VIB ($Pattern) present on 9.x host" } Else { "3rd-Party/OEM VIB ($Pattern) blocks ESX 9.1.1 upgrade" }
				If (-not $VibKBLinks.Contains($KB_VIB_OEM_3RDPARTY))   { $VibKBLinks.Add($KB_VIB_OEM_3RDPARTY) }
				If (-not $VibKBLinks.Contains($KB_VIB_ESX9_DEP_ERROR)) { $VibKBLinks.Add($KB_VIB_ESX9_DEP_ERROR) }
				If (-not $VibKBLinks.Contains($KB_VIB_REMOVAL_HOWTO))  { $VibKBLinks.Add($KB_VIB_REMOVAL_HOWTO) }
			}
		}

		If ($VIB.AcceptanceLevel -eq "CommunitySupported") {
			$MustUninstall = $true
			$Reason += "CommunitySupported VIB unsupported in ESX 9.1.1"
			If (-not $VibKBLinks.Contains($KB_VIB_OEM_3RDPARTY))   { $VibKBLinks.Add($KB_VIB_OEM_3RDPARTY) }
			If (-not $VibKBLinks.Contains($KB_VIB_ESX9_DEP_ERROR)) { $VibKBLinks.Add($KB_VIB_ESX9_DEP_ERROR) }
			If (-not $VibKBLinks.Contains($KB_VIB_REMOVAL_HOWTO))  { $VibKBLinks.Add($KB_VIB_REMOVAL_HOWTO) }
		} ElseIf (-not $IsESX9 -and $VIB.Vendor -notmatch "^VMware|^VMW|^Broadcom" -and $VIB.AcceptanceLevel -eq "PartnerSupported") {
			$MustUninstall = $true
			$Reason += "Non-VMware PartnerSupported VIB ($($VIB.Vendor)) - remove or stage 9.1.1 async VIB"
			If (-not $VibKBLinks.Contains($KB_VIB_OEM_3RDPARTY))   { $VibKBLinks.Add($KB_VIB_OEM_3RDPARTY) }
			If (-not $VibKBLinks.Contains($KB_VIB_ESX9_DEP_ERROR)) { $VibKBLinks.Add($KB_VIB_ESX9_DEP_ERROR) }
			If (-not $VibKBLinks.Contains($KB_VIB_REMOVAL_HOWTO))  { $VibKBLinks.Add($KB_VIB_REMOVAL_HOWTO) }
		}

		If ($MustUninstall) {
			$VIBsToUninstallList += [PSCustomObject]@{
				Name            = $VIB.Name
				Version         = $VIB.Version
				Vendor          = $VIB.Vendor
				AcceptanceLevel = $VIB.AcceptanceLevel
				Reason          = ($Reason -join '; ')
				KBUrl           = ($VibKBLinks -join ' | ')
			}
		}
	}

	# 6. Gather VMNICs, Storage Adapters, OtherPCI Count, Local Drives, RAM, Datastore Counts, SMART Health, Boot Media & Cluster Peer Compliance
	# --------------------------------------------------------------------------
	$NICList = $esxcli.network.nic.list.Invoke() | Sort-Object { [int]($_.Name -replace '\D+', '') }, Name
	$TotalVMNICs = $NICList.Count
	$VMNICRange = if ($TotalVMNICs -gt 0) { "$($NICList[0].Name) - $($NICList[-1].Name)" } Else { "None" }

	$StorageAdapters = $esxcli.storage.core.adapter.list.Invoke() | Sort-Object { [int]($_.HBAName -replace '\D+', '') }, HBAName
	$HostHBAs = $VMHostObj | Get-VMHostHba
	$TotalStorageAdapters = $StorageAdapters.Count
	$VMHBARange = if ($TotalStorageAdapters -gt 0) { "$($StorageAdapters[0].HBAName) - $($StorageAdapters[-1].HBAName)" } Else { "None" }

	# Build Mapped PCI lookup for NICs and HBAs so OtherPCI count excludes them
	$MappedPCIs = @{}
	ForEach ($NIC in $NICList) {
		If ($NIC.PCIDevice) { $MappedPCIs[$NIC.PCIDevice] = $true }
	}
	ForEach ($HBA in $HostHBAs) {
		If ($HBA.Pci) { $MappedPCIs[$HBA.Pci] = $true }
	}

	$PCIDevices = $esxcli.hardware.pci.list.Invoke() | Sort-Object Address
	$OtherPCIDevices = @($PCIDevices | Where-Object {
		-not $MappedPCIs.ContainsKey($_.Address) -and
		-not ($_.DeviceClassName -match "Bridge|System peripheral|PIC|Timer|DMA|Serial bus" -and [string]::IsNullOrWhiteSpace($_.ModuleName))
	})
	$TotalOtherPCIDevices = $OtherPCIDevices.Count

	$CoreDevices = @($esxcli.storage.core.device.list.Invoke())
	$LocalDriveDevices = @($CoreDevices | Where-Object {
		$_.DeviceType -eq "Direct-Access" -and
		($_.IsLocal -eq $true -or $_.IsLocal -eq "true") -and
		$_.Model -notmatch "Virtual|CD-ROM|DVD|iDRAC"
	})
	$TotalLocalDrives = $LocalDriveDevices.Count
	$HostRAMTotalGB = [int][Math]::Floor($VMHostObj.MemoryTotalGB)

	# Gather Mounted Datastore Counts per Protocol/Type
	$HostDsCounts          = Get-HostDatastoreCounts -HostObject $VMHostObj -EsxCliObj $esxcli
	$FiberChannelVMFSCount = $HostDsCounts.FiberChannelVMFSCount
	$iSCSIVMFSCount        = $HostDsCounts.iSCSIVMFSCount
	$NFSVMFSCount          = $HostDsCounts.NFSVMFSCount
	$vSANDatastoreCount    = $HostDsCounts.vSANDatastoreCount
	$vVOLDatastoreCount    = $HostDsCounts.vVOLDatastoreCount
	$vVOLDeprecationKB     = if ($vVOLDatastoreCount -ge 1) { $KB_VVOL_DEPRECATION } Else { "" }

	# Evaluate SMART Wear Health ("healthy" or "nothealthy") and Correlate Boot Media via ($CoreDevices | Where-Object {$_.IsBootDevice -eq $true})
	$SmartWearMetrics     = Get-HostSmartWearStatus -EsxCliObj $esxcli -LocalDevices $LocalDriveDevices
	$BootDetails          = Get-HostBootMediaDetails -EsxCliObj $esxcli -HostViewObj $HostView -CoreDevices $CoreDevices -StorageAdapters $StorageAdapters
	$BootMediaDevice      = $BootDetails.BootMediaDevice
	$BootMediaType        = $BootDetails.BootMediaType
	$BootMediaCapacity    = $BootDetails.BootMediaCapacity
	$BootMediaPersistence = $BootDetails.BootMediaPersistence

	# Evaluate Cluster Peer Consistency (VMNICs, VMNIC Connection States, vmhbas, OtherPCI Devices, Local Drives, RAM, and Datastore Counts)
	$ClusterHostCount = 1
	$ClusterHardwareCompliance = "N/A (Standalone Host)"
	$ClusterNonComplianceFlags = "None (Standalone Host)"

	If ($HostCluster) {
		If (-not $ClusterBaselineCache.ContainsKey($ClusterName)) {
			$ClusterMembers = $HostCluster | Get-VMHost | Sort-Object -Property Name
			$MemberStats = @()
			ForEach ($Member in $ClusterMembers) {
				$MemberStats += Get-HostHardwareCounts -HostObject $Member
			}
			$ClusterBaselineCache[$ClusterName] = $MemberStats
		}

		$AllClusterMembers = $ClusterBaselineCache[$ClusterName]
		$ClusterHostCount = $AllClusterMembers.Count
		$ConnectedPeers = $AllClusterMembers | Where-Object { $_.ConnectionState -eq "Connected" }

		$MismatchItems = @()

		If (($AllClusterMembers | Where-Object { $_.ConnectionState -ne "Connected" }).Count -gt 0) {
			$MismatchItems += "Disconnected Peer(s) in Cluster"
		}

		$DistinctVMNICCounts = @($ConnectedPeers | Select-Object -ExpandProperty VMNICCount -Unique)
		If ($DistinctVMNICCounts.Count -gt 1) {
			$MismatchItems += "VMNIC Count Mismatch (Host: $TotalVMNICs vs Cluster: $($DistinctVMNICCounts -join '/'))"
		}

		# Validate that all connected hosts in the cluster share identical Connected ($true/$false) states across every VMNIC
		$AllClusterNicKeys = [System.Collections.Generic.List[string]]::new()
		ForEach ($Peer in $ConnectedPeers) {
			If ($Peer.VMNICStates) {
				ForEach ($NicKey in $Peer.VMNICStates.Keys) {
					If (-not $AllClusterNicKeys.Contains($NicKey)) {
						$AllClusterNicKeys.Add($NicKey)
					}
				}
			}
		}
		$SortedClusterNicKeys = $AllClusterNicKeys | Sort-Object { [int]($_ -replace '\D+', '') }, { $_ }
		$MismatchedNicStates = @()
		ForEach ($NicKey in $SortedClusterNicKeys) {
			$StateSet = @($ConnectedPeers | ForEach-Object {
				If ($_.VMNICStates -and $_.VMNICStates.Contains($NicKey)) {
					[String]$_.VMNICStates[$NicKey]
				} Else {
					"Missing"
				}
			} | Select-Object -Unique)

			If ($StateSet.Count -gt 1) {
				$HostNicState = if ($NICList | Where-Object { $_.Name.ToUpper() -eq $NicKey }) {
					[String](($NICList | Where-Object { $_.Name.ToUpper() -eq $NicKey } | Select-Object -First 1).LinkStatus -eq "Up")
				} Else {
					"Missing"
				}
				$MismatchedNicStates += "$NicKey (Host: $HostNicState vs Cluster: $($StateSet -join '/'))"
			}
		}
		If ($MismatchedNicStates.Count -gt 0) {
			$MismatchItems += "VMNIC Connection State Mismatch [$($MismatchedNicStates -join ', ')]"
		}

		$DistinctVMHBACounts = @($ConnectedPeers | Select-Object -ExpandProperty VMHBACount -Unique)
		If ($DistinctVMHBACounts.Count -gt 1) {
			$MismatchItems += "vmhba Count Mismatch (Host: $TotalStorageAdapters vs Cluster: $($DistinctVMHBACounts -join '/'))"
		}

		$DistinctOtherPCICounts = @($ConnectedPeers | Select-Object -ExpandProperty OtherPCICount -Unique)
		If ($DistinctOtherPCICounts.Count -gt 1) {
			$MismatchItems += "OtherPCI Count Mismatch (Host: $TotalOtherPCIDevices vs Cluster: $($DistinctOtherPCICounts -join '/'))"
		}

		$DistinctDriveCounts = @($ConnectedPeers | Select-Object -ExpandProperty LocalDriveCount -Unique)
		If ($DistinctDriveCounts.Count -gt 1) {
			$MismatchItems += "Drive Count Mismatch (Host: $TotalLocalDrives vs Cluster: $($DistinctDriveCounts -join '/'))"
		}

		$DistinctRAMAmounts = @($ConnectedPeers | Select-Object -ExpandProperty RAMTotalGB -Unique)
		If ($DistinctRAMAmounts.Count -gt 1) {
			$MismatchItems += "RAM Amount Mismatch (Host: ${HostRAMTotalGB}GB vs Cluster: $(($DistinctRAMAmounts | ForEach-Object { "${_}GB" }) -join '/'))"
		}

		# Validate that all connected hosts in the cluster have identical counts for each VMFS/Datastore category
		$DistinctFcVmfsCounts = @($ConnectedPeers | Select-Object -ExpandProperty FiberChannelVMFSCount -Unique)
		If ($DistinctFcVmfsCounts.Count -gt 1) {
			$MismatchItems += "FiberChannelVMFSCount Mismatch (Host: $FiberChannelVMFSCount vs Cluster: $($DistinctFcVmfsCounts -join '/'))"
		}

		$DistinctIscsiVmfsCounts = @($ConnectedPeers | Select-Object -ExpandProperty iSCSIVMFSCount -Unique)
		If ($DistinctIscsiVmfsCounts.Count -gt 1) {
			$MismatchItems += "iSCSIVMFSCount Mismatch (Host: $iSCSIVMFSCount vs Cluster: $($DistinctIscsiVmfsCounts -join '/'))"
		}

		$DistinctNfsVmfsCounts = @($ConnectedPeers | Select-Object -ExpandProperty NFSVMFSCount -Unique)
		If ($DistinctNfsVmfsCounts.Count -gt 1) {
			$MismatchItems += "NFSVMFSCount Mismatch (Host: $NFSVMFSCount vs Cluster: $($DistinctNfsVmfsCounts -join '/'))"
		}

		$DistinctVsanCounts = @($ConnectedPeers | Select-Object -ExpandProperty vSANDatastoreCount -Unique)
		If ($DistinctVsanCounts.Count -gt 1) {
			$MismatchItems += "vSANDatastoreCount Mismatch (Host: $vSANDatastoreCount vs Cluster: $($DistinctVsanCounts -join '/'))"
		}

		$DistinctVvolCounts = @($ConnectedPeers | Select-Object -ExpandProperty vVOLDatastoreCount -Unique)
		If ($DistinctVvolCounts.Count -gt 1) {
			$MismatchItems += "vVOLDatastoreCount Mismatch (Host: $vVOLDatastoreCount vs Cluster: $($DistinctVvolCounts -join '/'))"
		}

		If ($MismatchItems.Count -gt 0) {
			$ClusterHardwareCompliance = "NON-COMPLIANT - Cluster Hardware/Datastore Mismatch Detected"
			$ClusterNonComplianceFlags = "FLAG: Cluster Non-Compliance ($($MismatchItems -join '; '))"
		} Else {
			$ClusterHardwareCompliance = "Compliant - Matches All $ClusterHostCount Cluster Hosts"
			$ClusterNonComplianceFlags = "None"
		}
	}

	If ($IsESX9) {
		$OverallESX911Ready = if ($VMHostObj.Version -eq "9.1.1") {
			"Already Running ESX 9.1.1"
		} Else {
			"Already Running ESX 9.x ($($VMHostObj.Version))"
		}
	} Else {
		$IsBootUnsupported = ($BootMediaType -match "^(SD Card|USB Flash)" -or $BootMediaPersistence -match "^Non-Persistent")
		$OverallESX911Ready = if ($CPUSupportedByESX911 -eq "No" -or $VIBsToUninstallList.Count -gt 0 -or $IsBootUnsupported -or $SmartWearMetrics -eq "nothealthy" -or $vVOLDatastoreCount -ge 1) { "Action Required" } elseif ($CPUSupportedByESX911 -eq "Verify HCL") { "Verify HCL" } else { "Ready" }
	}

	# Build Base Single-Row Host Object (ordered dictionary for deterministic column order)
	$HostProps = [ordered]@{
		ConnectionServer               = $Server
		HostName                       = $VMHostObj.Name
		HostConnectionState            = $ConnState
		HostConnectionAssessment       = "Connected to $Server"
		PartOfCluster                  = $PartOfCluster
		ClusterName                    = $ClusterName
		ClusterHostCount               = $ClusterHostCount
		HostVMNICCount                 = $TotalVMNICs
		HostVMHBACount                 = $TotalStorageAdapters
		HostOtherPCICount              = $TotalOtherPCIDevices
		HostLocalDriveCount            = $TotalLocalDrives
		HostRAMTotalGB                 = $HostRAMTotalGB
		FiberChannelVMFSCount          = $FiberChannelVMFSCount
		iSCSIVMFSCount                 = $iSCSIVMFSCount
		NFSVMFSCount                   = $NFSVMFSCount
		vSANDatastoreCount             = $vSANDatastoreCount
		vVOLDatastoreCount             = $vVOLDatastoreCount
		vVOLDeprecationKB              = $vVOLDeprecationKB
		SmartWearMetrics               = $SmartWearMetrics
		BootMediaDevice                = $BootMediaDevice
		BootMediaType                  = $BootMediaType
		BootMediaCapacity              = $BootMediaCapacity
		BootMediaPersistence           = $BootMediaPersistence
		ClusterHardwareCompliance      = $ClusterHardwareCompliance
		ClusterNonComplianceFlags      = $ClusterNonComplianceFlags
		ESXiVersion                    = $VMHostObj.Version
		ESXiBuild                      = $VMHostObj.Build
		HostMajorBranchAssessment      = $HostVersionNote
		ServerManufacturer             = $VMHostObj.Manufacturer
		ServerModel                    = $VMHostObj.Model
		CPUModel                       = $CPUModel
		CPUSockets                     = $CPUSockets
		CPUCores                       = $CPUCores
		CPUSupportedByESX911           = $CPUSupportedByESX911
		CPUSupportNotes                = $CPUSupportNotes
		CPUCompatibilityKB             = $CPUCompatibilityKB
		BiosVersion                    = $BiosVersion
		BMCFirmwareVersion             = $BMCFirmware
		BMCIPAddress                   = $BMCIPAddress
		BMCFQDN                        = $BMCFQDN
		TPMModuleInstalled             = $TPMModuleInstalled
		SecureBootEnabled              = $SecureBootEnabled
		QuickBootEnabled               = $QuickBootEnabled
		VirtualizationModeEnabled      = $VirtualizationModeEnabled
		VMNICRange                     = $VMNICRange
		StorageAdapterRange            = $VMHBARange
	}

	# Dynamically Append Separate Columns for Each VMNIC (VMNIC0 .. VMNICxx)
	ForEach ($NIC in $NICList) {
		$NicArgs = $esxcli.network.nic.get.CreateArgs()
		$NicArgs.nicname = $NIC.Name
		$NicDetail = $esxcli.network.nic.get.Invoke($NicArgs)

		$NicPrefix = $NIC.Name.ToUpper()
		$NicConnected = ($NIC.LinkStatus -eq "Up")
		$NicDriver = $NicDetail.DriverInfo.Driver
		$NicFw = if ($NicDetail.DriverInfo.FirmwareVersion) { $NicDetail.DriverInfo.FirmwareVersion } Else { "Unknown" }
		$NicHealth = "Link:$($NIC.LinkStatus) / Admin:$($NIC.AdminStatus) / Speed:$($NIC.Speed)Mb"
		$NicCompat = Get-ESX911Compatibility -DriverName $NicDriver -DeviceDescription $NIC.Description -VIBCollection $AllVIBs -IsAlreadyESX9 $IsESX9 -HostVersion $VMHostObj.Version

		If (-not $IsESX9) {
			If ($NicCompat.SupportedStatus -eq "No") { $OverallESX911Ready = "Action Required" }
			ElseIf ($NicCompat.SupportedStatus -ne "Yes" -and $OverallESX911Ready -eq "Ready") { $OverallESX911Ready = "Verify HCL" }
		}

		$HostProps["$($NicPrefix)_Name"]                  = $NIC.Name
		$HostProps["$($NicPrefix)_Description"]           = $NIC.Description
		$HostProps["$($NicPrefix)_Connected"]             = $NicConnected
		$HostProps["$($NicPrefix)_VIB"]                   = $NicCompat.VIBDisplay
		$HostProps["$($NicPrefix)_Firmware"]              = $NicFw
		$HostProps["$($NicPrefix)_Health"]                = $NicHealth
		$HostProps["$($NicPrefix)_SupportedByESX911"]     = $NicCompat.SupportedStatus
		$HostProps["$($NicPrefix)_ESX911Assessment"]      = $NicCompat.AssessmentDetail
	}

	# Dynamically Append Separate Columns for Each Storage Adapter (vmhbaX .. vmhbaZ)
	ForEach ($Adapter in $StorageAdapters) {
		$HbaName = $Adapter.HBAName
		$HbaPrefix = $HbaName.ToLower()
		$HbaDriver = $Adapter.Driver
		$HbaLinkState = $Adapter.LinkState
		$HbaDescription = $Adapter.Description
		$MatchingHostHba = $HostHBAs | Where-Object { $_.Device -eq $HbaName } | Select-Object -First 1
		$HbaStatus = if ($MatchingHostHba -and $MatchingHostHba.Status) { $MatchingHostHba.Status } Else { $HbaLinkState }

		$FwVer = "N/A"
		Try {
			$SasDev = $esxcli.storage.san.sas.list.Invoke() | Where-Object { $_.AdapterName -eq $HbaName }
			If ($SasDev.FirmwareVersion) {
				$FwVer = ($SasDev.FirmwareVersion -replace "Firmware Package Version:\s*", "").Trim()
			}
		} Catch {}

		If ($FwVer -eq "N/A") {
			Try {
				$FcDev = $esxcli.storage.san.fc.list.Invoke() | Where-Object { $_.Adapter -eq $HbaName }
				If ($FcDev.FirmwareVersion) { $FwVer = $FcDev.FirmwareVersion }
			} Catch {}
		}

		If ($FwVer -eq "N/A") {
			Try {
				$NvmeDev = $esxcli.nvme.device.list.Invoke() | Where-Object { $_.HbaName -eq $HbaName }
				If ($NvmeDev.FirmwareRevision) { $FwVer = $NvmeDev.FirmwareRevision }
			} Catch {}
		}

		$HbaHealth = "State:$HbaStatus / Link:$HbaLinkState"
		$HbaCompat = Get-ESX911Compatibility -DriverName $HbaDriver -DeviceDescription $HbaDescription -VIBCollection $AllVIBs -IsAlreadyESX9 $IsESX9 -HostVersion $VMHostObj.Version

		If (-not $IsESX9) {
			If ($HbaCompat.SupportedStatus -eq "No") { $OverallESX911Ready = "Action Required" }
			ElseIf ($HbaCompat.SupportedStatus -ne "Yes" -and $OverallESX911Ready -eq "Ready") { $OverallESX911Ready = "Verify HCL" }
		}

		$HostProps["$($HbaPrefix)_Name"]                  = $HbaName
		$HostProps["$($HbaPrefix)_Description"]           = $HbaDescription
		$HostProps["$($HbaPrefix)_VIB"]                   = $HbaCompat.VIBDisplay
		$HostProps["$($HbaPrefix)_Firmware"]              = $FwVer
		$HostProps["$($HbaPrefix)_Health"]                = $HbaHealth
		$HostProps["$($HbaPrefix)_SupportedByESX911"]     = $HbaCompat.SupportedStatus
		$HostProps["$($HbaPrefix)_ESX911Assessment"]      = $HbaCompat.AssessmentDetail
	}

	# Evaluate OtherPCI devices for overall readiness without creating individual OtherPCI1..N columns
	ForEach ($PCI in $OtherPCIDevices) {
		$OtherDriver = if ($PCI.ModuleName) { $PCI.ModuleName } Else { "None / Native" }
		$OtherCompat = Get-ESX911Compatibility -DriverName $OtherDriver -DeviceDescription $PCI.DeviceName -VIBCollection $AllVIBs -IsAlreadyESX9 $IsESX9 -HostVersion $VMHostObj.Version

		If (-not $IsESX9) {
			If ($OtherCompat.SupportedStatus -eq "No") { $OverallESX911Ready = "Action Required" }
			ElseIf ($OtherCompat.SupportedStatus -ne "Yes" -and $OverallESX911Ready -eq "Ready") { $OverallESX911Ready = "Verify HCL" }
		}
	}

	# Dynamically Append Separate Columns for Each Non-VMware VIB Installed
	$OtherVIBs = @($AllVIBs | Where-Object {
		$_.Vendor -notmatch "^VMware|^VMW|^Broadcom" -and
		$_.Name -notin ($NICList | ForEach-Object { $_.Driver }) -and
		$_.Name -notin ($StorageAdapters | ForEach-Object { $_.Driver })
	})
	$OtherVibIndex = 0
	ForEach ($OVib in $OtherVIBs) {
		$OtherVibIndex++
		$HostProps["OtherNonVMwareVIB$($OtherVibIndex)_Name"]       = $OVib.Name
		$HostProps["OtherNonVMwareVIB$($OtherVibIndex)_Version"]    = $OVib.Version
		$HostProps["OtherNonVMwareVIB$($OtherVibIndex)_Vendor"]     = $OVib.Vendor
		$HostProps["OtherNonVMwareVIB$($OtherVibIndex)_Acceptance"] = $OVib.AcceptanceLevel
	}
	$HostProps["TotalOtherNonVMwareVIBs"] = $OtherVibIndex

	# Dynamically Append Separate Columns for Each VIB Flagged for Uninstall Before ESX 9.1.1 (with KB HTTPS links)
	$UninstallVibIndex = 0
	ForEach ($UVib in $VIBsToUninstallList) {
		$UninstallVibIndex++
		$HostProps["UninstallVIB$($UninstallVibIndex)_Name"]    = $UVib.Name
		$HostProps["UninstallVIB$($UninstallVibIndex)_Version"] = $UVib.Version
		$HostProps["UninstallVIB$($UninstallVibIndex)_Vendor"]  = $UVib.Vendor
		$HostProps["UninstallVIB$($UninstallVibIndex)_Reason"]  = $UVib.Reason
		$HostProps["UninstallVIB$($UninstallVibIndex)_KB"]      = $UVib.KBUrl
	}
	$HostProps["TotalVIBsToUninstallBeforeESX911"] = $UninstallVibIndex
	$HostProps["VIBsToRemove"]                     = if ($VIBsToUninstallList.Count -gt 0) { ($VIBsToUninstallList.Name -join ", ") } Else { "N/A" }
	$HostProps["OverallESX911ReadinessStatus"]     = $OverallESX911Ready

	$AllHostReports += [PSCustomObject]$HostProps
	Write-Host "  Completed: $($VMHostObj.Name)" -ForegroundColor Green
}

# ==============================================================================
# NORMALIZE COLUMNS ACROSS ALL HOSTS & EXPORT 1 LINE PER HOST TO CONSOLIDATED CSV
# ==============================================================================
If ($AllHostReports.Count -gt 0) {
	# Collect superset of all property names in order so every host gets its own columns aligned across 1 single row per host
	$OrderedColumns = [System.Collections.Generic.List[string]]::new()
	ForEach ($ReportObj in $AllHostReports) {
		ForEach ($PropName in $ReportObj.PSObject.Properties.Name) {
			If (-not $OrderedColumns.Contains($PropName)) {
				$OrderedColumns.Add($PropName)
			}
		}
	}

	# Fields that should remain empty ("") rather than "N/A" when not populated
	$AllowEmptyColumns = @("BMCFQDN", "CPUCompatibilityKB", "vVOLDeprecationKB")

	$NormalizedReports = ForEach ($ReportObj in $AllHostReports) {
		$NormHash = [ordered]@{}
		ForEach ($Col in $OrderedColumns) {
			$Prop = $ReportObj.PSObject.Properties[$Col]
			If ($Prop) {
				$NormHash[$Col] = Format-SingleLineCsvValue $Prop.Value
			} ElseIf ($AllowEmptyColumns -contains $Col) {
				$NormHash[$Col] = ""
			} Else {
				$NormHash[$Col] = "N/A"
			}
		}
		[PSCustomObject]$NormHash
	}

	# Naming Convention:
	# - Single host specified (-VMHost with 1 item): <Date_HH-mm>-<VMHostShortName>.csv
	# - List of hosts, Cluster, or All VCSA hosts:    <Date_HH-mm>-<VCSAFQDN>.csv
	If ($IsSingleHostRun) {
		$SingleName = $AllHostReports[0].HostName
		$HostShortName = if ($SingleName -match '^\d{1,3}(\.\d{1,3}){3}$') {
			$SingleName
		} Else {
			($SingleName -split '\.')[0]
		}
		$SafeFileTarget = $HostShortName -replace '[^a-zA-Z0-9\-]', '_'
	} Else {
		$SafeFileTarget = $Server -replace '[^a-zA-Z0-9\-\.]', '_'
	}

	$CsvFileName = "$($DateStamp)-$($SafeFileTarget).csv"
	$CsvPath = Join-Path -Path $OutputDirectory -ChildPath $CsvFileName

	$NormalizedReports | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
	Write-Host "CSV Saved -> $CsvPath (Total Hosts: $($NormalizedReports.Count))" -ForegroundColor Green
}

# Disconnect Session
Write-Host "Disconnecting from $Server..."
Disconnect-VIServer -Server $VIServer -Confirm:$false | Out-Null
Write-Host "Audit complete." -ForegroundColor Green