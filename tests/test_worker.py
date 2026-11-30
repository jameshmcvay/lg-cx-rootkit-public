import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('root_worker', ROOT/'tv/root_worker.py')
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)


def cred():
    value = bytearray(b'\xa5' * 72)
    struct.pack_into('<9I', value, 0, 2, *([w.UID, w.GID]*4))
    return bytes(value)


class Guards(unittest.TestCase):
    def test_import_does_not_load_libc(self):
        self.assertIsNone(w.libc)

    def test_all_eight_identity_fields_checked(self):
        self.assertTrue(w.identity_matches(cred()))
        for offset in range(4, 36, 4):
            wrong = bytearray(cred())
            struct.pack_into('<I', wrong, offset, 0)
            self.assertFalse(w.identity_matches(bytes(wrong)))
        for wrong in (None, b'', b'\0'*72, cred()[:-1]):
            self.assertFalse(w.identity_matches(wrong))

    def test_patch_is_68_bytes_and_preserves_reserved_fields(self):
        before = cred()
        patch_bytes = w.credential_patch(before)
        self.assertEqual(len(patch_bytes), 68)
        after = before[:4] + patch_bytes
        self.assertEqual(after[:4], before[:4])
        self.assertEqual(after[4:36], b'\0'*32)
        self.assertEqual(after[36:48], before[36:48])
        self.assertEqual(struct.unpack('<3Q', after[48:72]), (w.CAP,)*3)

    def test_patch_refuses_bad_identity(self):
        with self.assertRaises(RuntimeError):
            w.credential_patch(b'\0'*72)

    def test_exact_firmware_and_every_identity_field(self):
        os_info = dict(webos_manufacturing_version='04.64.00', core_os_release='5.6.2-21')
        device = dict(product_id='OLED55CX6LA', board_type='O20_DVB', hardware_id='HE_DTV_W20O_AFABABAA')
        release = '4.4.84-219.jcl4tvmr.6'
        w.firmware_guard(os_info, device, release)
        for source in (os_info, device):
            for key in source:
                wrong = dict(source, **{key:'different'})
                with self.assertRaises(RuntimeError):
                    w.firmware_guard(wrong if source is os_info else os_info,
                                     wrong if source is device else device, release)
        with self.assertRaises(RuntimeError):
            w.firmware_guard(os_info, device, 'different')

    def test_non_tv_platform_refused_before_open(self):
        with patch.object(w.sys, 'platform', 'darwin'), patch('builtins.open') as opened:
            with self.assertRaises(RuntimeError):
                w.platform_check()
            opened.assert_not_called()

    def test_ascii_task_names_python2_and_3_compatible(self):
        self.assertTrue(w.printable(b'worker\0ignored'))
        for value in (b'', b'\0name', b'\x80bad', b'bad\n'):
            self.assertFalse(w.printable(value))

    def test_kernel_sites_allow_stock_and_known_volatile_values(self):
        for choice in (0, -1):
            sites = {a:bytes.fromhex(values[choice]) for a,values in w.KERNEL_SITES}
            with patch.object(w, 'read_phys', side_effect=lambda a,n:sites[a]):
                self.assertEqual(len(w.kernel_guard()), 5)

    def test_kernel_site_mismatch_refused(self):
        for bad in (None, b'wrong'):
            with patch.object(w, 'read_phys', return_value=bad), self.assertRaises(RuntimeError):
                w.kernel_guard()

    def test_out_of_range_reads_do_not_fork(self):
        with patch.object(w.os, 'fork') as fork, patch.object(w, 'deadline', None):
            for address,size in [(-1,4),(w.RANGE_TOP,4),(0,0),(0,4097)]:
                self.assertIsNone(w.read_phys(address,size))
            fork.assert_not_called()

    def test_out_of_range_writes_do_not_open_device(self):
        with patch.object(w.os, 'open') as opened:
            for pointer,data in [(0,b'x'*68),(w.PAGE_OFFSET+w.RANGE_TOP-16,b'x'*68),(w.PAGE_OFFSET,b'x')]:
                with self.assertRaises(RuntimeError):
                    w.write_credentials(pointer,data)
            opened.assert_not_called()

    def test_write_exactly_cred_plus_four_and_close(self):
        fake = Mock()
        fake.syscall.return_value = 0x2000
        data = w.credential_patch(cred())
        with patch.object(w,'libc',fake), patch.object(w.os,'open',return_value=91), \
             patch.object(w.os,'close') as close, patch.object(w.ctypes,'memmove') as copy:
            w.write_credentials(w.PAGE_OFFSET+0x12345000,data)
            copy.assert_called_once_with(0x2004,data,68)
            close.assert_called_once_with(91)
            self.assertEqual(fake.munmap.call_count,1)

    def test_unsafe_request_refused_before_root(self):
        cases = [{},dict(mode='activate',argv=[],system=False),dict(mode='run',argv=['id'],system=False),
                 dict(mode='check',argv=[],system=True),dict(mode='prove',argv=['/bin/sh'],system=False),
                 dict(mode='run',argv=['/bin/echo','\0'],system=False),dict(mode='run',argv=['/bin/echo'],system=1)]
        for request in cases:
            with patch.object(w,'obtain_root') as root, self.assertRaises(RuntimeError):
                w.execute_request(request)
            root.assert_not_called()


class WorkerFlow(unittest.TestCase):
    @contextlib.contextmanager
    def environment(self, root_succeeds=True, bad_rename=False, bad_cred=False, changed_pointer=False):
        task, pointer = w.PAGE_OFFSET+0x2000, w.PAGE_OFFSET+0x4000
        state = dict(name=b'', rooted=False)
        fake = Mock()
        def rename(unused,name,*args):
            state['name']=name
            return 0
        fake.prctl.side_effect=rename
        def read(addr,n):
            if addr==task+w.COMM_OFF: return (b'not-own' if bad_rename else state['name'])+b'\0'
            if addr==pointer and n==72: return b'\0'*72 if bad_cred else cred()
            raise AssertionError((addr,n))
        queries=[]
        def rq(addr):
            queries.append(addr)
            return pointer+8 if changed_pointer and len(queries)>1 else pointer
        def write(addr,data):
            self.assertEqual(addr,pointer)
            self.assertEqual(data,w.credential_patch(cred()))
            state['rooted']=root_succeeds
        with contextlib.ExitStack() as stack:
            replacements=[('platform_check',Mock(return_value=dict(uidBefore=w.UID))),
                ('acquire_lock',Mock(return_value=91)),('no_other_venc',Mock()),('init_libc',Mock()),
                ('libc',fake),('kernel_guard',Mock(return_value=[])),('task_for_name',Mock(return_value=task)),
                ('rd',Mock(side_effect=read)),('rq',Mock(side_effect=rq)),('write_credentials',Mock(side_effect=write))]
            objects={}
            for name,value in replacements:
                objects[name]=stack.enter_context(patch.object(w,name,value))
            stack.enter_context(patch.object(w.os,'getuid',side_effect=lambda:0 if state['rooted'] else w.UID))
            stack.enter_context(patch.object(w.os,'geteuid',side_effect=lambda:0 if state['rooted'] else w.UID))
            objects['close']=stack.enter_context(patch.object(w.os,'close'))
            yield objects

    def test_check_never_locks_reads_or_writes(self):
        with self.environment() as env:
            result,lock=w.obtain_root('check')
            self.assertEqual(result['result'],'SUPPORTED_PLATFORM')
            self.assertIsNone(lock)
            for name in ('acquire_lock','kernel_guard','rd','write_credentials'):
                env[name].assert_not_called()

    def test_audit_never_writes_credentials(self):
        with self.environment() as env:
            result,lock=w.obtain_root('audit')
            self.assertEqual(result['result'],'READ_ONLY_AUDIT_PASS')
            self.assertFalse(result['memoryWrites'])
            self.assertEqual(lock,91)
            env['write_credentials'].assert_not_called()

    def test_prove_root(self):
        with self.environment() as env:
            result,lock=w.obtain_root('prove')
            self.assertEqual(result['uidAfter'],0)
            self.assertEqual(result['attempt'],1)
            self.assertEqual(env['write_credentials'].call_count,1)

    def test_rename_mismatch_refuses_without_write(self):
        with self.environment(bad_rename=True) as env:
            with self.assertRaisesRegex(RuntimeError,'own rename'):
                w.obtain_root('prove')
            env['write_credentials'].assert_not_called()
            env['close'].assert_called_once_with(91)

    def test_bad_credentials_refuse_without_write(self):
        with self.environment(bad_cred=True) as env:
            with self.assertRaises(RuntimeError): w.obtain_root('prove')
            env['write_credentials'].assert_not_called()

    def test_changed_pointer_refuses_without_write(self):
        with self.environment(changed_pointer=True) as env:
            with self.assertRaises(RuntimeError): w.obtain_root('prove')
            env['write_credentials'].assert_not_called()

    def test_failed_root_is_bounded(self):
        with self.environment(root_succeeds=False) as env:
            with self.assertRaisesRegex(RuntimeError,'bounded'):
                w.obtain_root('prove')
            self.assertEqual(env['write_credentials'].call_count,20)

    def test_exec_only_after_proof_with_clean_environment(self):
        class ExecObserved(BaseException): pass
        request=dict(mode='run',argv=['/bin/echo','a b','$(not-a-shell)'],system=True)
        with self.environment(), patch.object(w.os,'chroot',create=True) as chroot, \
             patch.object(w.os,'chdir') as chdir, patch.object(w.os,'execve',side_effect=ExecObserved) as execute:
            with self.assertRaises(ExecObserved): w.execute_request(request)
            chroot.assert_called_once_with('/proc/1/root')
            chdir.assert_called_once_with('/')
            executable,argv,env=execute.call_args.args
            self.assertEqual(executable,'/bin/echo')
            self.assertEqual(argv,request['argv'])
            self.assertNotIn('LD_PRELOAD',env)

    def test_failed_proof_never_executes(self):
        with self.environment(bad_cred=True), patch.object(w.os,'execve') as execute:
            with self.assertRaises(RuntimeError): w.execute_request(dict(mode='run',argv=['/bin/sh'],system=False))
            execute.assert_not_called()


class TaskWalk(unittest.TestCase):
    def run_walk(self, duplicate=False, broken=False):
        offset=0x40; head=w.INIT_TASK_V+offset; a=w.PAGE_OFFSET+0x2000; b=w.PAGE_OFFSET+0x4000
        target=b'own'
        def rd(address,n):
            if address==head and n==16: return struct.pack('<QQ',a+offset,b+offset)
            if address==a+w.COMM_OFF: return target+b'\0'
            if address==b+w.COMM_OFF: return (target if duplicate else b'other')+b'\0'
            return None
        values={head:a+offset,a+offset+8:head,a+w.CRED_OFF:w.PAGE_OFFSET+0x9000,
                a+offset:b+offset,b+offset:b+offset if broken else head}
        with patch.object(w,'rd',side_effect=rd),patch.object(w,'rq',side_effect=lambda p:values.get(p)):
            return w.task_for_name(target)

    def test_exactly_one_task(self): self.assertEqual(self.run_walk(),w.PAGE_OFFSET+0x2000)
    def test_duplicate_name_refused(self):
        with self.assertRaises(RuntimeError): self.run_walk(duplicate=True)
    def test_broken_cycle_refused(self):
        with self.assertRaises(RuntimeError): self.run_walk(broken=True)


class LockTests(unittest.TestCase):
    def test_lock_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(w,'UID',os.getuid()), \
             patch.object(w,'LOCK_PATH',str(Path(tmp)/'lock')):
            fd=w.acquire_lock()
            try:
                with self.assertRaises(OSError): w.acquire_lock()
            finally: os.close(fd)
            fd=w.acquire_lock(); os.close(fd)

    def test_symlink_and_wrong_permissions_refused(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(w,'UID',os.getuid()):
            target=Path(tmp)/'target'; target.write_text('retain')
            link=Path(tmp)/'link'; link.symlink_to(target)
            with patch.object(w,'LOCK_PATH',str(link)),self.assertRaises(OSError): w.acquire_lock()
            target.chmod(0o666)
            with patch.object(w,'LOCK_PATH',str(target)),self.assertRaises(RuntimeError): w.acquire_lock()
            self.assertEqual(target.read_text(),'retain')


if __name__ == '__main__':
    unittest.main()
