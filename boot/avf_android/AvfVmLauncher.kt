package dev.hros.avf

import android.os.IBinder
import android.os.ParcelFileDescriptor
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.lang.reflect.Array as ReflectArray
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

private const val PLATFORM_VERSION = "~1.0"
private const val VM_DISPLAY_NAME = "HR-OS"
private const val ROOT_DISK_BLOCK_ID = "hros_root"
private const val INSTANCE_ID_BYTES = 64
private const val VIRTUALIZATION_SERVICE_NAME = "android.system.virtualizationservice"
private const val CLS_VIRT_SERVICE_MGR = "android.system.virtualmachine.VirtualizationService"
private const val CLS_SERVICE_MANAGER = "android.os.ServiceManager"
private const val CLS_VIRT_STUB = "android.system.virtualizationservice.IVirtualizationService\$Stub"
private const val CLS_RAW_CFG = "android.system.virtualizationservice.VirtualMachineRawConfig"
private const val CLS_VM_CFG = "android.system.virtualizationservice.VirtualMachineConfig"
private const val CLS_DISK_IMAGE = "android.system.virtualizationservice.DiskImage"
private const val CLS_PARTITION = "android.system.virtualizationservice.Partition"
private const val CLS_CPU_OPTIONS = "android.system.virtualizationservice.CpuOptions"
private const val CLS_CPU_TOPOLOGY = "android.system.virtualizationservice.CpuOptions\$CpuTopology"
private const val CLS_INPUT_DEVICE = "android.system.virtualizationservice.InputDevice"
private const val CLS_SHARED_PATH = "android.system.virtualizationservice.SharedPath"
private const val CLS_CUSTOM_MEM = "android.system.virtualizationservice.CustomMemoryBackingFile"
private const val CLS_DEV_ASSIGN_CFG = "android.system.virtualizationservice.DeviceAssignmentConfig"
private const val CLS_ASSIGN_DEV_SEL = "android.system.virtualizationservice.AssignableDeviceSelector"

private const val METHOD_GET_INSTANCE = "getInstance"
private const val METHOD_GET_BINDER = "getBinder"
private const val METHOD_ALLOCATE_INSTANCE_ID = "allocateInstanceId"
private const val METHOD_WAIT_FOR_SERVICE = "waitForService"
private const val METHOD_AS_INTERFACE = "asInterface"
private const val METHOD_RAW_CONFIG = "rawConfig"
private const val METHOD_CREATE_VM = "createVm"
private const val METHOD_GET_CID = "getCid"
private const val METHOD_START = "start"
private const val METHOD_CONNECT_VSOCK = "connectVsock"
private const val METHOD_CPU_COUNT = "cpuCount"
private const val METHOD_MATCH_HOST = "matchHost"

private const val FIELD_NAME = "name"
private const val FIELD_OS_NAME = "osName"
private const val FIELD_INSTANCE_ID = "instanceId"
private const val FIELD_ID = "id"
private const val FIELD_DEV_ASSIGN_CFG = "deviceAssignmentConfig"
private const val FIELD_DEVICES = "devices"
private const val FIELD_KERNEL = "kernel"
private const val FIELD_DISKS = "disks"
private const val FIELD_MEMORY_MIB = "memoryMib"
private const val FIELD_NUM_CPUS = "numCpus"
private const val FIELD_CPU_OPTIONS = "cpuOptions"
private const val FIELD_CPU_TOPOLOGY = "cpuTopology"
private const val FIELD_HUGE_PAGES = "hugePages"
private const val FIELD_BOOST_UCLAMP = "boostUclamp"
private const val FIELD_PROTECTED_VM = "protectedVm"
private const val FIELD_PLATFORM_VERSION = "platformVersion"
private const val FIELD_TASK_PROFILES = "taskProfiles"
private const val FIELD_TEE_SERVICES = "teeServices"
private const val FIELD_HOST_SERVICES = "hostServices"
private const val FIELD_PFLASH = "pflash"
private const val FIELD_INPUT_DEVICES = "inputDevices"
private const val FIELD_SHARED_PATHS = "sharedPaths"
private const val FIELD_CUSTOM_MEM_FILES = "customMemoryBackingFiles"
private const val FIELD_IMAGE = "image"
private const val FIELD_PARTITIONS = "partitions"
private const val FIELD_WRITABLE = "writable"

private const val PIPE_LABEL_CONSOLE = "console"
private const val PIPE_LABEL_VMM_LOG = "vmm-log"
private const val THREAD_PIPE_PREFIX = "avf-pipe-"
private const val PIPE_READ_CHUNK_BYTES = 4096
private const val VSOCK_CONNECT_ATTEMPTS = 80
private const val VSOCK_RETRY_DELAY_MS = 150L
private const val CREATE_VM_ARITY_V5 = 5
private const val CREATE_VM_ARITY_V4 = 4

internal data class LaunchedAvfVm(
    val vmBinder: Any,
    val virtServiceKeepAlive: Any?,
    val guestCid: Int,
    val hugePagesEnabled: Boolean,
    val boostUclampEnabled: Boolean,
    val vsockPfd: ParcelFileDescriptor,
)

internal object AvfVmLauncher {
    private fun setOptionalField(target: Any, fieldName: String, value: Any?): Boolean {
        val field = target.javaClass.fields.firstOrNull { it.name == fieldName } ?: return false
        field.set(target, value)
        return true
    }

    private fun setOptionalBoolField(target: Any, fieldName: String, value: Boolean): Boolean {
        val field = target.javaClass.fields.firstOrNull { it.name == fieldName } ?: return false
        field.setBoolean(target, value)
        return true
    }

    private fun setOptionalEmptyArrayField(target: Any, fieldName: String, elementClsName: String) {
        val field = target.javaClass.fields.firstOrNull { it.name == fieldName } ?: return
        try {
            val elemCls = Class.forName(elementClsName)
            field.set(target, ReflectArray.newInstance(elemCls, 0))
        } catch (err: ClassNotFoundException) {
            System.err.println("[AvfVmLauncher] optional AIDL type $elementClsName absent: ${err.message}")
        }
    }

    private fun closePfdQuietly(pfd: ParcelFileDescriptor?, label: String) {
        if (pfd == null) return
        try {
            pfd.close()
        } catch (err: IOException) {
            System.err.println("[AvfVmLauncher] failed closing $label: ${err.message}")
        }
    }

    private fun pumpPipe(
        label: String,
        pfd: ParcelFileDescriptor,
        running: AtomicBoolean,
        logStreamProvider: () -> OutputStream?,
    ) {
        val thread = Thread {
            try {
                ParcelFileDescriptor.AutoCloseInputStream(pfd).use { fis ->
                    val buf = ByteArray(PIPE_READ_CHUNK_BYTES)
                    while (running.get()) {
                        val count = fis.read(buf)
                        if (count <= 0) {
                            break
                        }
                        System.out.print(String(buf, 0, count, StandardCharsets.UTF_8))
                        System.out.flush()
                        val logOut = logStreamProvider()
                        if (logOut != null) {
                            synchronized(logOut) {
                                logOut.write(buf, 0, count)
                                logOut.flush()
                            }
                        }
                    }
                }
            } catch (err: IOException) {
                if (running.get()) {
                    System.err.println("[AvfVmLauncher] pipe $label ended: ${err.message}")
                }
            }
        }
        thread.isDaemon = true
        thread.name = "$THREAD_PIPE_PREFIX$label"
        thread.start()
    }

    private fun acquireVirtualizationService(logLine: (String) -> Unit): Pair<Any, Any?> {
        // Android 14-17+ (including Android 17 SDK 37): spawn dedicated virtmgr RPC instance
        // and retain a strong reference so ART's Cleaner never closes mClientFd mid-session.
        try {
            val vsMgrCls = Class.forName(CLS_VIRT_SERVICE_MGR)
            val getInstanceMethod = vsMgrCls.getDeclaredMethod(METHOD_GET_INSTANCE).apply { isAccessible = true }
            val getBinderMethod = vsMgrCls.getDeclaredMethod(METHOD_GET_BINDER).apply { isAccessible = true }
            val vsInstance = getInstanceMethod.invoke(null)
            if (vsInstance != null) {
                val binderSvc = getBinderMethod.invoke(vsInstance)
                if (binderSvc != null) {
                    logLine("[AvfBridge] Bound Android AVF virtmgr via $CLS_VIRT_SERVICE_MGR")
                    return binderSvc to vsInstance
                }
            }
        } catch (err: ClassNotFoundException) {
            logLine("[AvfBridge] Falling back to legacy ServiceManager AVF binding (${err.message})")
        }
        val smCls = Class.forName(CLS_SERVICE_MANAGER)
        val waitForService = smCls.getMethod(METHOD_WAIT_FOR_SERVICE, String::class.java)
        val binder = waitForService.invoke(null, VIRTUALIZATION_SERVICE_NAME) as? IBinder
            ?: error("Unable to bind $VIRTUALIZATION_SERVICE_NAME")
        val svcStubCls = Class.forName(CLS_VIRT_STUB)
        val asInterface = svcStubCls.getMethod(METHOD_AS_INTERFACE, IBinder::class.java)
        val svc = asInterface.invoke(null, binder)
            ?: error("IVirtualizationService.Stub.asInterface returned null")
        return svc to null
    }

    private fun configureCpuTopology(raw: Any, numCpus: Int, matchHostCpus: Boolean) {
        val numCpusField = raw.javaClass.fields.firstOrNull { it.name == FIELD_NUM_CPUS }
        if (numCpusField != null) {
            numCpusField.setInt(raw, numCpus)
            return
        }
        val cpuOptsField = raw.javaClass.fields.firstOrNull { it.name == FIELD_CPU_OPTIONS } ?: return
        val cpuOptsCls = Class.forName(CLS_CPU_OPTIONS)
        val cpuTopoCls = Class.forName(CLS_CPU_TOPOLOGY)
        val cpuOpts = cpuOptsCls.getDeclaredConstructor().newInstance()
        val topo = if (matchHostCpus) {
            cpuTopoCls.getMethod(METHOD_MATCH_HOST, Boolean::class.javaPrimitiveType).invoke(null, true)
        } else {
            cpuTopoCls.getMethod(METHOD_CPU_COUNT, Int::class.javaPrimitiveType).invoke(null, numCpus)
        }
        cpuOptsCls.getField(FIELD_CPU_TOPOLOGY).set(cpuOpts, topo)
        cpuOptsField.set(raw, cpuOpts)
    }

    private fun connectGuestVsock(vm: Any, logLine: (String) -> Unit): ParcelFileDescriptor {
        val connectMethod = vm.javaClass.getMethod(METHOD_CONNECT_VSOCK, Int::class.javaPrimitiveType)
        var lastError: Throwable? = null
        for (attempt in 1..VSOCK_CONNECT_ATTEMPTS) {
            try {
                val pfd = connectMethod.invoke(vm, AvfProtocol.VSOCK_PORT) as? ParcelFileDescriptor
                if (pfd != null) {
                    logLine("[AvfBridge] Connected virtio-vsock port=${AvfProtocol.VSOCK_PORT} on attempt $attempt")
                    return pfd
                }
            } catch (err: Throwable) {
                lastError = err.cause ?: err
            }
            Thread.sleep(VSOCK_RETRY_DELAY_MS)
        }
        error("Failed to connect virtio-vsock port ${AvfProtocol.VSOCK_PORT}: ${lastError?.message}")
    }

    fun launchAndConnect(
        kernelPath: String,
        diskPath: String?,
        memoryMib: Int,
        numCpus: Int,
        matchHostCpus: Boolean,
        running: AtomicBoolean,
        logStreamProvider: () -> OutputStream?,
        logLine: (String) -> Unit,
    ): LaunchedAvfVm {
        val (svc, keepAlive) = acquireVirtualizationService(logLine)
        val rawCls = Class.forName(CLS_RAW_CFG)
        val raw = rawCls.getDeclaredConstructor().newInstance()
        val diskCls = Class.forName(CLS_DISK_IMAGE)
        val partCls = Class.forName(CLS_PARTITION)
        val kernelPfd = ParcelFileDescriptor.open(File(kernelPath), ParcelFileDescriptor.MODE_READ_ONLY)
        var openedDiskPfd: ParcelFileDescriptor? = null
        var consolePipe: Array<ParcelFileDescriptor>? = null
        var logPipe: Array<ParcelFileDescriptor>? = null
        var consoleReadOwned = false
        var logReadOwned = false
        val hugePagesEnabled: Boolean
        val boostUclampEnabled: Boolean
        val vm = try {
            val disksArray = if (!diskPath.isNullOrEmpty()) {
                val diskFile = File(diskPath)
                require(diskFile.isFile) { "Disk image not found: $diskPath" }
                val dpfd = ParcelFileDescriptor.open(diskFile, ParcelFileDescriptor.MODE_READ_WRITE)
                openedDiskPfd = dpfd
                val diskObj = diskCls.getDeclaredConstructor().newInstance()
                val emptyParts = ReflectArray.newInstance(partCls, 0)
                val diskIdSet = setOptionalField(diskObj, FIELD_ID, ROOT_DISK_BLOCK_ID)
                if (!diskIdSet) {
                    logLine("[AvfBridge] Legacy DiskImage schema without id field")
                }
                diskCls.getField(FIELD_IMAGE).set(diskObj, dpfd)
                diskCls.getField(FIELD_PARTITIONS).set(diskObj, emptyParts)
                diskCls.getField(FIELD_WRITABLE).setBoolean(diskObj, true)
                val arr = ReflectArray.newInstance(diskCls, 1)
                ReflectArray.set(arr, 0, diskObj)
                arr
            } else {
                ReflectArray.newInstance(diskCls, 0)
            }

            val nameSet = setOptionalField(raw, FIELD_NAME, VM_DISPLAY_NAME)
            val osNameSet = setOptionalField(raw, FIELD_OS_NAME, "")
            val devAssignField = rawCls.fields.firstOrNull { it.name == FIELD_DEV_ASSIGN_CFG }
            if (devAssignField != null) {
                val devAssignCls = Class.forName(CLS_DEV_ASSIGN_CFG)
                val devAssign = devAssignCls.getDeclaredConstructor().newInstance()
                setOptionalEmptyArrayField(devAssign, FIELD_DEVICES, CLS_ASSIGN_DEV_SEL)
                devAssignField.set(raw, devAssign)
            }
            if (!osNameSet) {
                logLine("[AvfBridge] Legacy VirtualMachineRawConfig without osName")
            }
            val allocIdMethod = svc.javaClass.methods.firstOrNull {
                it.name == METHOD_ALLOCATE_INSTANCE_ID && it.parameterCount == 0
            }
            val instanceId = try {
                allocIdMethod?.invoke(svc) as? ByteArray
            } catch (err: Throwable) {
                System.err.println("[AvfBridge] allocateInstanceId fallback: ${err.cause?.message ?: err.message}")
                null
            } ?: ByteArray(INSTANCE_ID_BYTES).also { SecureRandom().nextBytes(it) }
            val idSet = setOptionalField(raw, FIELD_INSTANCE_ID, instanceId)

            rawCls.getField(FIELD_KERNEL).set(raw, kernelPfd)
            rawCls.getField(FIELD_DISKS).set(raw, disksArray)
            rawCls.getField(FIELD_MEMORY_MIB).setInt(raw, memoryMib)
            configureCpuTopology(raw, numCpus, matchHostCpus)
            rawCls.getField(FIELD_PROTECTED_VM).setBoolean(raw, false)
            rawCls.getField(FIELD_PLATFORM_VERSION).set(raw, PLATFORM_VERSION)
            hugePagesEnabled = setOptionalBoolField(raw, FIELD_HUGE_PAGES, true)
            boostUclampEnabled = setOptionalBoolField(raw, FIELD_BOOST_UCLAMP, true)
            val profilesSet = setOptionalField(raw, FIELD_TASK_PROFILES, emptyArray<String>())
            val teeSet = setOptionalField(raw, FIELD_TEE_SERVICES, emptyArray<String>())
            val hostSet = setOptionalField(raw, FIELD_HOST_SERVICES, emptyArray<String>())
            val pflashSet = setOptionalField(raw, FIELD_PFLASH, ReflectArray.newInstance(ParcelFileDescriptor::class.java, 0))
            setOptionalEmptyArrayField(raw, FIELD_INPUT_DEVICES, CLS_INPUT_DEVICE)
            setOptionalEmptyArrayField(raw, FIELD_SHARED_PATHS, CLS_SHARED_PATH)
            setOptionalEmptyArrayField(raw, FIELD_CUSTOM_MEM_FILES, CLS_CUSTOM_MEM)
            if (!nameSet && !idSet && !profilesSet && !teeSet && !hostSet && !pflashSet) {
                logLine("[AvfBridge] Minimal VirtualMachineRawConfig schema detected")
            }

            val vmCfgCls = Class.forName(CLS_VM_CFG)
            val vmConfig = vmCfgCls.getMethod(METHOD_RAW_CONFIG, rawCls).invoke(null, raw)
                ?: error("VirtualMachineConfig.rawConfig returned null")

            val cPipe = ParcelFileDescriptor.createPipe()
            consolePipe = cPipe
            val lPipe = ParcelFileDescriptor.createPipe()
            logPipe = lPipe
            pumpPipe(PIPE_LABEL_CONSOLE, cPipe[0], running, logStreamProvider)
            consoleReadOwned = true
            pumpPipe(PIPE_LABEL_VMM_LOG, lPipe[0], running, logStreamProvider)
            logReadOwned = true

            val createVm5 = svc.javaClass.methods.firstOrNull {
                it.name == METHOD_CREATE_VM && it.parameterCount == CREATE_VM_ARITY_V5
            }
            val createVm4 = svc.javaClass.methods.firstOrNull {
                it.name == METHOD_CREATE_VM && it.parameterCount == CREATE_VM_ARITY_V4
            }
            when {
                createVm5 != null -> createVm5.invoke(svc, vmConfig, cPipe[1], null, lPipe[1], null)
                createVm4 != null -> createVm4.invoke(svc, vmConfig, cPipe[1], null, lPipe[1])
                else -> svc.javaClass.getMethod(
                    METHOD_CREATE_VM,
                    vmCfgCls,
                    ParcelFileDescriptor::class.java,
                    ParcelFileDescriptor::class.java,
                ).invoke(svc, vmConfig, cPipe[1], lPipe[1])
            } ?: error("IVirtualizationService.createVm returned null")
        } finally {
            closePfdQuietly(kernelPfd, "kernelPfd")
            closePfdQuietly(openedDiskPfd, "diskPfd")
            closePfdQuietly(consolePipe?.get(1), "consolePipe[1]")
            closePfdQuietly(logPipe?.get(1), "logPipe[1]")
            if (!consoleReadOwned) {
                closePfdQuietly(consolePipe?.get(0), "consolePipe[0]")
            }
            if (!logReadOwned) {
                closePfdQuietly(logPipe?.get(0), "logPipe[0]")
            }
        }

        val cid = vm.javaClass.getMethod(METHOD_GET_CID).invoke(vm) as Int
        val diskLabel = diskPath ?: "none"
        val cpuLabel = if (matchHostCpus) "match_host" else numCpus.toString()
        logLine(
            "[AvfBridge] Created pKVM VM cid=$cid mem=${memoryMib}MiB cpus=$cpuLabel " +
                "hugePages=$hugePagesEnabled uclamp=$boostUclampEnabled disk=$diskLabel",
        )
        vm.javaClass.getMethod(METHOD_START).invoke(vm)
        logLine("[AvfBridge] Started pKVM VM cid=$cid")
        val vsockPfd = connectGuestVsock(vm, logLine)
        return LaunchedAvfVm(
            vmBinder = vm,
            virtServiceKeepAlive = keepAlive,
            guestCid = cid,
            hugePagesEnabled = hugePagesEnabled,
            boostUclampEnabled = boostUclampEnabled,
            vsockPfd = vsockPfd,
        )
    }
}
