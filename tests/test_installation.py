from contextlib import ExitStack
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from configuration import load_config
from bridgepaths import SETTINGS_ICONS
from installation import NativeService, PACKAGE_ADAPTERS, SUPPORT_TOOLS, PACKAGE_SCHEMA, SUPPORT_REVISION, CLI_NAME, BRIDGE_UPDATE_FILES
from state import write_state
from test_interpreter import fixture_runtime


class NativeServiceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.source = self.root / 'source'
        (self.source / 'scripts').mkdir(parents=True)
        (self.source / 'build').mkdir()
        (self.source / 'scripts/native.py').write_text('print("test fixture")\n')
        for name in ('decoder.py', 'decoder_route.py', 'startup.py'):
            (self.source / 'scripts' / name).write_text('# test fixture\n')
        for name in PACKAGE_ADAPTERS + SUPPORT_TOOLS:
            (self.source / 'build' / name).write_bytes(b'test fixture only')
        for name in BRIDGE_UPDATE_FILES:
            path = self.source / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b'test fixture only')
        fixture_runtime(self.source / 'python')
        (self.source / 'config.json').write_text('{}')
        self.config = replace(load_config(self.source / 'config.json', root=self.source), transport='usb', product_type='iPhone11,2')
        for name in ['user_file', 'identity_file', 'known_hosts_file', 'certificate_file', 'token_file']:
            path = getattr(self.config, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'private test fixture')
        self.home = patch('installation.Path.home', return_value=self.root)
        self.home.start()
        self.addCleanup(self.home.stop)
        self.service = NativeService(self.root / 'installed', self.source)
        self.profile = patch('installation.require_media_profile', return_value={'compatible': True})
        self.profile.start()
        self.addCleanup(self.profile.stop)

    def prepare(self):
        with patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            return self.service.prepare(self.config)

    def test_status_uses_current_decoder_observation_instead_of_startup_ready(self):
        run = self.service.package / 'runtime/native-fixture'
        run.mkdir(parents=True, mode=0o700)
        birth = (42, os.getuid(), 100, 1)
        write_state(self.service.state, {'phase': 'running', 'directory': str(run),
            'supervisor_birth': birth, 'decoder_route': {'enabled': True, 'ready': True}})
        with patch.object(self.service, 'registration', return_value={}), \
                patch('installation.process_birth', return_value=birth):
            self.assertFalse(self.service.status()['native_launch_support_ready'])
            for value, expected in (({'ready': True}, True), ({'ready': False}, False), ([], False)):
                write_state(run / 'decoder-route.json', value)
                self.assertEqual(self.service.status()['native_launch_support_ready'], expected)

    def test_startup_failure_before_run_directory_can_be_observed_and_stopped(self):
        self.service.base.mkdir(parents=True)
        birth = (42, os.getuid(), 100, 1)
        for alive in (True, False):
            write_state(self.service.state, {'phase': 'stopped' if not alive else 'startup_failed',
                'supervisor_birth': birth, 'startup_failure': 'container_access_denied',
                'startup_cleanup_verified': not alive})
            with patch.object(self.service, 'registration', return_value={}), \
                    patch('installation.process_birth', return_value=birth if alive else None):
                value = self.service.status()
            self.assertEqual(value['supervisor_alive'], alive)
            self.assertFalse(value['native_launch_support_ready'])
            self.assertFalse(value['backend_ready'])
            self.assertEqual(value['last_cleanup_verified'], not alive)
            self.assertEqual(value['startup_failure'], 'container_access_denied')

    def test_waiting_for_open_app_is_observable_without_claiming_readiness(self):
        self.service.base.mkdir(parents=True)
        birth = (42, os.getuid(), 100, 1)
        write_state(self.service.state, {'phase': 'waiting_for_mirroring_exit', 'supervisor_birth': birth})
        with patch.object(self.service, 'registration', return_value={'registered': True}), \
                patch('installation.process_birth', return_value=birth):
            value = self.service.status()
        self.assertEqual(value['phase'], 'waiting_for_mirroring_exit')
        self.assertTrue(value['supervisor_alive'])
        self.assertFalse(value['native_launch_support_ready'])
        self.assertFalse(value['backend_ready'])
        self.assertNotIn('startup_failure', value)

    def test_legacy_decoder_startup_failure_does_not_require_unstarted_launch_agent_restore(self):
        run = self.service.package / 'runtime/native-fixture'
        run.mkdir(parents=True, mode=0o700)
        birth = (42, os.getuid(), 100, 1)
        write_state(self.service.state, {'phase': 'stopped', 'directory': str(run), 'supervisor_birth': birth})
        result = {'backend_cleanup': {'cleanup_verified': True},
                  'decoder_route': {'enabled': True, 'mode': 'no_fls'},
                  'decoder_cleanup': {'cleanup_verified': True, 'original_avc_restored': True}}
        with patch.object(self.service, 'registration', return_value={}), \
                patch('installation.process_birth', return_value=None):
            write_state(run / 'result.json', result)
            self.assertTrue(self.service.status()['last_cleanup_verified'])
            for change in ({'decoder_cleanup': {'cleanup_verified': False, 'original_avc_restored': False}},
                           {'backend_cleanup': {'cleanup_verified': False}},
                           {'decoder_route': {'enabled': True, 'ready': True}},
                           {'launch_agent_attempted': True},
                           {'launch_agent_restore_error': 'failed'}):
                write_state(run / 'result.json', dict(result, **change))
                self.assertFalse(self.service.status()['last_cleanup_verified'])

    def test_package_uses_private_stable_files_and_excludes_apple_apps(self):
        for name in ('settings', *SETTINGS_ICONS):
            (self.source / 'build' / name).write_bytes(name.encode())
        self.prepare()
        value = self.service.validate_package()
        for name in ('settings', *SETTINGS_ICONS):
            self.assertIn('build/' + name, value['files'])
        config = load_config(self.service.package / 'config.json')
        self.assertEqual(config.identity_file, self.service.package / 'private/identity')
        self.assertEqual(config.certificate_file, self.service.package / 'private/certificate.der')
        self.assertEqual(config.system_app, self.config.system_app)
        self.assertFalse(self.service.plist.exists())
        self.assertEqual((self.service.package / 'build/inspector').stat().st_mode & 0o777, 0o700)
        self.assertTrue(all(not name.endswith('.app') for name in value['files']))
        for name in value['files']:
            self.assertEqual((self.service.package / name).stat().st_mode & 0o077, 0)

    def test_bundled_service_uses_an_independent_stable_interpreter(self):
        fixture_runtime(self.source / 'python')
        self.prepare()
        self.assertEqual(self.service.validate_package()['schema_version'], PACKAGE_SCHEMA)
        executable = self.service.package / 'build' / CLI_NAME
        self.assertEqual(self.service.definition(self.config)['ProgramArguments'], [str(executable), 'run-service'])
        (self.source / 'python/bin/python3').write_bytes(b'changed source')
        self.service.validate_package()

    def test_missing_bundled_interpreter_prevents_service_start(self):
        fixture_runtime(self.source / 'python'); self.prepare()
        (self.service.package / 'python/bin/python3').unlink()
        with self.assertRaises((OSError, RuntimeError)), patch.object(self.service, 'command') as command:
            self.service.start()
        command.assert_not_called()

    def test_runtime_update_keeps_a_stable_service_path(self):
        self.prepare()
        definition = self.service.definition(self.config)
        original = (self.service.package / 'python/bin/python3').read_bytes()
        executable = self.source / 'python/bin/python3'
        executable.write_bytes(original + b'updated')
        manifest = self.source / 'python/manifest.json'
        data = json.loads(manifest.read_text())
        data['files']['bin/python3'] = hashlib.sha256(executable.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(data))
        self.assertEqual((self.service.package / 'python/bin/python3').read_bytes(), original)
        with patch.object(self.service, 'registration', return_value={}), \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            self.service.prepare(self.config, replace_package=True)
        self.assertEqual(self.service.definition(self.config), definition)
        self.assertEqual((self.service.package / 'python/bin/python3').read_bytes(), original + b'updated')

    def test_installed_interpreter_survives_gui_python_change(self):
        self.prepare()
        before = self.service.definition(self.config)
        with patch('installation.sys.executable', '/different/app/python'):
            self.assertEqual(self.service.definition(self.config), before)

    def test_changed_file_is_rejected_before_starting(self):
        self.prepare()
        (self.service.package / 'scripts/native.py').write_text('changed')
        with patch.object(self.service, 'command') as command:
            with self.assertRaisesRegex(RuntimeError, 'file changed'):
                self.service.start()
            command.assert_not_called()

    def test_unknown_package_contract_is_rejected(self):
        self.prepare()
        path = self.service.package / 'manifest.json'
        original = json.loads(path.read_text())
        for changed in ({**original, 'schema_version': 1}, {**original, 'product': 'Other'}):
            write_state(path, changed)
            with self.assertRaisesRegex(RuntimeError, 'Invalid Mirra package'):
                self.service.validate_package()

    def test_replace_preserves_a_registered_package(self):
        self.prepare()
        before = (self.service.package / 'manifest.json').read_bytes()
        with patch.object(self.service, 'registration', return_value={'pid': '42'}):
            with self.assertRaisesRegex(RuntimeError, 'Stop the service'):
                self.service.prepare(self.config, replace_package=True)
        self.assertEqual((self.service.package / 'manifest.json').read_bytes(), before)

    def test_incompatible_host_cannot_stage_a_package(self):
        with patch('installation.require_media_profile', side_effect=RuntimeError('Unsupported host ABI')):
            with self.assertRaisesRegex(RuntimeError, 'Unsupported host ABI'):
                self.prepare()
        self.assertFalse(self.service.package.exists())

    def test_usb_and_wifi_use_the_same_login_job(self):
        usb = self.service.definition(self.config)
        ssh = self.service.definition(replace(self.config, transport='ssh'))
        self.assertEqual(usb, ssh)
        self.assertTrue(usb['RunAtLoad'])
        self.assertTrue(usb['KeepAlive'])
        self.assertEqual(usb['LimitLoadToSessionType'], 'Aqua')
        self.assertGreaterEqual(usb['ExitTimeOut'], 100)
        self.assertEqual(usb, plistlib.loads(plistlib.dumps(usb)))

    def install_plist(self, definition):
        self.service.plist.parent.mkdir(parents=True, exist_ok=True)
        self.service.plist.write_bytes(plistlib.dumps(definition))
        self.service.plist.chmod(0o600)
        return self.service.plist.read_bytes()

    def check_transport_migration(self, original, replacement):
        self.config = replace(self.config, transport=original)
        self.prepare()
        old_config = (self.service.package / 'config.json').read_bytes()
        previous = self.install_plist(self.service.definition(self.config))
        with patch.object(self.service, 'registration', return_value={}), \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            self.service.prepare(replace(self.config, transport=replacement), replace_package=True)
        # Preparation leaves login configuration untouched until install.
        self.assertEqual(self.service.plist.read_bytes(), previous)
        with patch.object(self.service, 'registration', return_value={}), \
                patch.object(self.service, 'start', side_effect=lambda: {'registered': True}) as start:
            result = self.service.install()
            start.assert_called_once()
            again = self.service.install()
        installed = load_config(self.service.package / 'config.json')
        self.assertEqual(installed.transport, replacement)
        self.assertEqual(plistlib.loads(self.service.plist.read_bytes()), self.service.definition(installed))
        self.assertEqual(self.service.plist.stat().st_mode & 0o777, 0o600)
        self.assertNotIn('previous_plist', result)
        self.assertEqual(self.service.plist.read_bytes(), previous)
        self.assertFalse(list(self.service.base.glob('service.previous.*.plist')))
        self.assertNotIn('previous_plist', again)
        packages = list(self.service.base.glob('previous-*'))
        self.assertEqual(len(packages), 1)
        self.assertEqual((packages[0] / 'config.json').read_bytes(), old_config)

    def test_stopped_usb_installation_can_switch_to_ssh(self):
        self.check_transport_migration('usb', 'ssh')

    def test_stopped_ssh_installation_can_switch_to_usb(self):
        self.check_transport_migration('ssh', 'usb')

    def test_manifest_cannot_select_an_unrecognized_entrypoint(self):
        self.prepare()
        path = self.service.package / 'manifest.json'
        manifest = json.loads(path.read_text())
        manifest['files']['scripts/foreign.py'] = manifest['files'].pop('scripts/native.py')
        write_state(path, manifest)
        with self.assertRaisesRegex(RuntimeError, 'missing required files'):
            self.service.validate_package()

    def test_source_update_preserves_installed_wifi_profile_and_credentials(self):
        self.config = replace(self.config, transport='ssh', ssh_host='bridge.local', ssh_port=2200,
                              host_key_alias='verified-bridge')
        self.prepare()
        previous = load_config(self.service.package / 'config.json')
        credentials = {name: getattr(previous, name).read_bytes() for name in
                       ('identity_file', 'user_file', 'known_hosts_file', 'certificate_file', 'token_file')}
        (self.source / 'scripts/native.py').write_text('print("updated fixture")\n')
        with patch.object(self.service, 'registration', return_value={}), \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            self.service.prepare(replace_package=True)
        current = load_config(self.service.package / 'config.json')
        self.assertEqual(current, previous)
        for name, data in credentials.items():
            self.assertEqual(getattr(current, name).read_bytes(), data)
        self.assertEqual((self.service.package / 'scripts/native.py').read_text(), 'print("updated fixture")\n')
        self.service.validate_package()

    def legacy_package(self):
        self.prepare()
        path = self.service.package / 'manifest.json'
        manifest = json.loads(path.read_text())
        manifest['schema_version'] = 4
        manifest.pop('support_revision')
        for name in ('scripts/decoder.py', 'scripts/decoder_route.py', 'build/decoder-route.dylib', 'build/' + CLI_NAME):
            manifest['files'].pop(name)
            (self.service.package / name).unlink()
        write_state(path, manifest)
        return manifest

    def test_legacy_upgrade_preserves_roothide_bridge_credentials_and_normal_decoder_setting(self):
        self.config = replace(self.config, transport='ssh', path_mode='roothide',
                              ssh_host='bridge.local', decoder_route='normal')
        legacy = self.legacy_package()
        self.assertEqual(self.service.validate_package(), legacy)
        self.assertTrue(self.service.needs_update())
        previous = load_config(self.service.package / 'config.json')
        credentials = {name: getattr(previous, name).read_bytes() for name in
                       ('identity_file', 'user_file', 'known_hosts_file', 'certificate_file', 'token_file')}
        self.install_plist(self.service.definition(previous, manifest=legacy))
        with patch.object(self.service, 'registration', return_value={}), \
             patch.object(self.service, 'stop', return_value={}) as stop, \
             patch.object(self.service, 'start', return_value={}), \
             patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            self.service.update_saved()
        stop.assert_called_once()
        self.assertFalse(self.service.needs_update())
        current = load_config(self.service.package / 'config.json')
        self.assertEqual(current, previous)
        for name, data in credentials.items():
            self.assertEqual(getattr(current, name).read_bytes(), data)
        self.assertTrue((self.service.package / 'build/decoder-route.dylib').is_file())

    def assert_ssh_era_update_is_preserved(self, revision):
        self.prepare()
        path = self.service.package / 'manifest.json'
        manifest = json.loads(path.read_text())
        if revision is None:
            manifest['schema_version'] = 4
            manifest.pop('support_revision')
        else:
            manifest['support_revision'] = revision
        for name in ('build/' + CLI_NAME, *BRIDGE_UPDATE_FILES, 'private/token'):
            manifest['files'].pop(name)
            (self.service.package / name).unlink()
        profile = self.service.package / 'config.json'
        saved = json.loads(profile.read_text())
        saved['backend'].pop('service')
        write_state(profile, saved)
        manifest['files']['config.json'] = hashlib.sha256(profile.read_bytes()).hexdigest()
        write_state(path, manifest)
        configured = load_config(profile, root=self.source)
        self.assertTrue(configured.token_file.is_file())  # Another profile's default must not be used.
        self.service.validate_package()
        self.install_plist(self.service.definition(configured, manifest=manifest))
        before = {file: file.read_bytes() for file in self.service.package.rglob('*') if file.is_file()}
        previous = self.service.plist.read_bytes()
        with patch.object(self.service, 'stop') as stop, \
                patch.object(self.service, 'prepare') as prepare, \
                patch.object(self.service, 'install') as install, \
                patch('installation.load_config', side_effect=lambda path: load_config(path, root=self.source)), \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(RuntimeError, 'SSH-era installation'):
                self.service.update_saved()
        stop.assert_not_called()
        prepare.assert_not_called()
        install.assert_not_called()
        self.assertEqual(self.service.plist.read_bytes(), previous)
        self.assertEqual({file: file.read_bytes() for file in self.service.package.rglob('*') if file.is_file()}, before)
        self.assertEqual(list(self.service.base.glob('previous-*')), [])
        with patch.object(self.service, 'registration', return_value={}), \
                patch('sharingd.SharingdAgent.restore_detached') as restore, \
                patch('installation.load_config', side_effect=lambda path: load_config(path, root=self.source)), \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(RuntimeError, 'SSH-era installation'):
                self.service.prepare(replace_package=True)
        restore.assert_not_called()
        self.assertEqual({file: file.read_bytes() for file in self.service.package.rglob('*') if file.is_file()}, before)

    def test_token_free_legacy_package_preserves_existing_support(self):
        self.assert_ssh_era_update_is_preserved(None)

    def test_token_free_revision27_package_preserves_existing_support(self):
        self.assert_ssh_era_update_is_preserved(27)

    def test_missing_replacement_credentials_preserve_package_and_sharingd(self):
        self.prepare()
        before = (self.service.package / 'manifest.json').read_bytes()
        for attribute in ('token_file', 'certificate_file'):
            for mode in ('missing', 'empty', 'whitespace'):
                if attribute == 'certificate_file' and mode == 'whitespace':
                    continue
                with self.subTest(attribute=attribute, mode=mode):
                    candidate = self.root / f'{attribute}-{mode}'
                    if mode == 'empty':
                        candidate.touch()
                    elif mode == 'whitespace':
                        candidate.write_text('  \n\t ')
                    replacement = replace(self.config, **{attribute: candidate})
                    with patch.object(self.service, 'registration', return_value={}), \
                            patch('sharingd.SharingdAgent.restore_detached') as restore, \
                            patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
                        with self.assertRaisesRegex(RuntimeError, attribute):
                            self.service.prepare(replacement, replace_package=True)
                    restore.assert_not_called()
                    self.assertEqual((self.service.package / 'manifest.json').read_bytes(), before)
                    self.assertEqual(list(self.service.base.glob('previous-*')), [])
                    self.assertEqual(list(self.service.base.glob('.package-*')), [])

    def test_imported_ssh_era_profile_cannot_borrow_default_token(self):
        self.prepare()
        before = (self.service.package / 'manifest.json').read_bytes()
        profile = self.root / 'ssh-era-ready.json'
        saved = json.loads((self.service.package / 'config.json').read_text())
        saved['backend'].pop('service')
        write_state(profile, saved)
        imported = load_config(profile, root=self.source)
        self.assertTrue(imported.token_file.is_file())
        with patch.object(self.service, 'registration', return_value={}), \
                patch('sharingd.SharingdAgent.restore_detached') as restore, \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(RuntimeError, 'SSH-era installation'):
                self.service.prepare(imported, replace_package=True)
        restore.assert_not_called()
        self.assertEqual((self.service.package / 'manifest.json').read_bytes(), before)
        self.assertEqual(list(self.service.base.glob('previous-*')), [])

    def test_missing_saved_credentials_do_not_stop_or_replace_support(self):
        self.prepare()
        profile = self.service.package / 'config.json'
        original = json.loads(profile.read_text())
        path = self.service.package / 'manifest.json'
        manifest = json.loads(path.read_text())
        manifest['support_revision'] = SUPPORT_REVISION - 1
        for attribute in ('token_file', 'certificate_file'):
            for exists in (False, True):
                with self.subTest(attribute=attribute, empty=exists):
                    candidate = self.root / (attribute + ('-empty' if exists else '-missing'))
                    if exists:
                        candidate.touch()
                    saved = json.loads(json.dumps(original))
                    if attribute == 'token_file':
                        saved['backend']['service']['token_file'] = str(candidate)
                    else:
                        saved['backend']['certificate_file'] = str(candidate)
                    write_state(profile, saved)
                    manifest['files']['config.json'] = hashlib.sha256(profile.read_bytes()).hexdigest()
                    write_state(path, manifest)
                    before = path.read_bytes()
                    with patch.object(self.service, 'stop') as stop, \
                            patch.object(self.service, 'prepare') as prepare, \
                            patch.object(self.service, 'install') as install, \
                            patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
                        with self.assertRaisesRegex(RuntimeError, attribute):
                            self.service.update_saved()
                    stop.assert_not_called()
                    prepare.assert_not_called()
                    install.assert_not_called()
                    self.assertEqual(path.read_bytes(), before)
                    self.assertEqual(list(self.service.base.glob('previous-*')), [])

    def test_incomplete_update_preserves_running_old_package(self):
        self.legacy_package()
        before = (self.service.package / 'manifest.json').read_bytes()
        (self.source / 'build/decoder-route.dylib').unlink()
        with patch.object(self.service, 'stop') as stop, \
             patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(RuntimeError, 'missing decoder-route'):
                self.service.update_saved()
        stop.assert_not_called()
        self.assertEqual((self.service.package / 'manifest.json').read_bytes(), before)

    def pending_session(self):
        """Stopped support with the three recovery records seen after domain loss."""
        import decoder_route as decoder
        import launcher
        from sharingd import ORIGINAL_PLIST, PROGRAM
        from test_decoder_restore import FakeCtl

        self.prepare()
        manifest = self.service.package / 'manifest.json'
        value = json.loads(manifest.read_text())
        value['support_revision'] = SUPPORT_REVISION - 1
        write_state(manifest, value)
        self.install_plist(self.service.definition(self.config, manifest=value))
        run = self.service.package / 'runtime/native-20261110-000056'
        backend = run / 'backend-000009'
        backend.mkdir(parents=True, mode=0o700)
        birth = [42, os.getuid(), 100, 1]
        write_state(self.service.state, {'phase': 'stopped', 'directory': str(run), 'supervisor_birth': birth})
        write_state(run / 'result.json', {'launch_agent_restore_error': 'Domain does not support specified action',
            'backend_cleanup': {'cleanup_verified': False}, 'decoder_route': {'enabled': True},
            'decoder_cleanup': {'cleanup_verified': False, 'original_avc_restored': False}})
        write_state(backend / 'backend-children.json', {'broker': [44, os.getuid(), 100, 2]})
        cache = self.root / 'Library/Caches/Mirra'
        cache.mkdir(parents=True, mode=0o700)
        stage = self.root / 'decoder-stages/mirra-decoder-20261110-000056-fixture'
        stage.mkdir(parents=True, mode=0o700)
        write_state(cache / 'launch.json', {'schema_version': 1, 'directory': str(run),
            'owner_birth': birth, 'helper_socket': None})
        write_state(cache / 'sharing.json', {'schema_version': 1, 'directory': str(backend),
            'controller_birth': [45, os.getuid(), 100, 3], 'plist_sha256': 'a' * 64})
        write_state(cache / 'decoder-route.json', {'stage': str(stage), 'owner_birth': birth,
            'guardian_birth': [43, os.getuid(), 100, 4], 'deadline_monotonic': None, 'session': 'native support'})
        job_type = decoder.DecoderJob
        fake_decoder = FakeCtl(stage)
        patches = [
            patch.object(self.service, 'registration', return_value={}),
            patch('installation.process_birth', return_value=None),
            patch('ownership.process_birth', return_value=None),
            patch('sharingd.process_birth', return_value=None),
            patch('decoder_route.process_birth', return_value=None),
            patch('supervisor.process_birth', return_value=None),
            patch('decoder_route.CACHE', cache), patch('decoder_route.JOURNAL', cache / 'decoder-route.json'),
            patch('decoder_route.STAGES', stage.parent),
            patch('decoder_route.DecoderJob', side_effect=lambda path: job_type(path, fake_decoder)),
            patch('launcher.NativeAppObserver'),
            patch('sharingd.service', return_value={'path': str(ORIGINAL_PLIST), 'program': PROGRAM, 'injected': False}),
            patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)),
        ]
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        for patcher in patches:
            contexts.enter_context(patcher)
        self.recovery_command = contexts.enter_context(patch('launcher.NativeLaunchAgent.command',
            return_value=subprocess.CompletedProcess([], 0,
                f'path = {launcher.ORIGINAL}\nprogram = {launcher.AGENT}\npid = 99\n', '')))
        self.updated_start = contexts.enter_context(patch.object(self.service, 'start', return_value={}))
        return cache, run, stage

    def assert_update_preserved(self, before, journals):
        self.assertEqual((self.service.package / 'manifest.json').read_bytes(), before)
        self.assertFalse(list(self.service.base.glob('previous-*')))
        for path, data in journals.items():
            self.assertEqual(path.read_bytes(), data)
        self.updated_start.assert_not_called()

    def test_update_recovers_stopped_session_before_archiving_its_runtime(self):
        cache, run, stage = self.pending_session()
        config = load_config(self.service.package / 'config.json')
        credentials = {name: getattr(config, name).read_bytes() for name in
                       ('identity_file', 'user_file', 'known_hosts_file', 'certificate_file')}
        self.service.update_saved()
        self.assertFalse(any((cache / name).exists() for name in ('launch.json', 'sharing.json', 'decoder-route.json')))
        self.assertTrue(json.loads((stage / 'restored.json').read_text())['original_avc_restored'])
        self.assertFalse(self.service.needs_update())
        self.updated_start.assert_called_once()
        previous, = self.service.base.glob('previous-*')
        self.assertTrue((previous / 'runtime' / run.name / 'result.json').is_file())
        self.assertTrue((previous / 'runtime' / run.name / 'backend-000009/sharingd-last-restore.json').is_file())
        current = load_config(self.service.package / 'config.json')
        self.assertEqual(current, config)
        for name, data in credentials.items():
            self.assertEqual(getattr(current, name).read_bytes(), data)

    def verified_session_with_journals(self):
        cache, run, stage = self.pending_session()
        write_state(run / 'result.json', {'launch_agent_restored': {'state': 'running'},
            'backend_cleanup': {'cleanup_verified': True}, 'decoder_route': {'enabled': False}})
        self.assertTrue(self.service.status()['last_cleanup_verified'])
        return cache, stage

    def test_saved_update_reconciles_journals_even_after_verified_stop(self):
        cache, stage = self.verified_session_with_journals()
        config = load_config(self.service.package / 'config.json')
        token = config.token_file.read_bytes()
        self.service.update_saved()
        self.assertFalse(list(cache.glob('*.json')))
        self.assertTrue(json.loads((stage / 'restored.json').read_text())['original_avc_restored'])
        self.assertEqual(load_config(self.service.package / 'config.json'), config)
        self.assertEqual(config.token_file.read_bytes(), token)
        self.assertFalse(self.service.needs_update())
        self.updated_start.assert_called_once()

    def test_setup_finish_recovers_launch_journal_after_verified_stop(self):
        from onboarding import SetupWizard
        cache, _ = self.verified_session_with_journals()
        (cache / 'decoder-route.json').unlink()
        wizard = SetupWizard(service=self.service, root=self.source)
        identifier = 'a' * 32
        directory, _, ready = wizard.paths(identifier)
        directory.mkdir(parents=True, mode=0o700)
        wizard.save({'schema_version': 1, 'id': identifier, 'phase': 'ready'})
        write_state(ready, self.config.as_dict())
        with patch.object(wizard, 'host_check'), patch('readiness.observe', return_value={'state': 'ready'}):
            with patch('ownership.process_birth', return_value=(42, os.getuid(), 100, 1)), \
                    self.assertRaisesRegex(RuntimeError, 'still running') as blocked:
                wizard.finish(identifier)
            reply = wizard.failure(identifier, 'finish', blocked.exception)
            self.assertEqual(reply['phase'], 'ready')
            self.assertIn('app launch', reply['error'])
            self.assertNotIn('still running', reply['error'])
            self.assertEqual(wizard.finish(identifier)['phase'], 'installed')
        self.assertFalse(list(cache.glob('*.json')))
        self.updated_start.assert_called_once()

    def test_verified_stop_keeps_matching_detached_adapter_during_decoder_recovery(self):
        cache, stage = self.verified_session_with_journals()
        (cache / 'launch.json').unlink()
        journal = cache / 'sharing.json'
        original = journal.read_bytes()
        with patch('sharingd.SharingdAgent.detached_matches', return_value=True), \
                patch('sharingd.SharingdAgent.restore_detached') as restore:
            self.service.update_saved()
        restore.assert_not_called()
        self.assertEqual(journal.read_bytes(), original)
        self.assertTrue((stage / 'restored.json').is_file())
        self.assertFalse((cache / 'decoder-route.json').exists())

    def test_verified_stop_cannot_override_running_backend_child(self):
        cache, _ = self.verified_session_with_journals()
        before = (self.service.package / 'manifest.json').read_bytes()
        journals = {path: path.read_bytes() for path in cache.glob('*.json')}
        with patch('supervisor.process_birth', return_value=(44, os.getuid(), 100, 2)), \
                self.assertRaisesRegex(RuntimeError, 'backend children are still running'):
            self.service.update_saved()
        self.assert_update_preserved(before, journals)
        self.service.update_saved()
        self.updated_start.assert_called_once()

    def test_journal_created_during_staging_prevents_package_move(self):
        cache, _ = self.verified_session_with_journals()
        before = (self.service.package / 'manifest.json').read_bytes()
        journal = cache / 'launch.json'
        data = journal.read_bytes()

        def stage(command, **kwargs):
            if 'compileall' in command:
                journal.write_bytes(data)
            return subprocess.CompletedProcess(command, 0)

        with patch('installation.subprocess.run', side_effect=stage), \
                self.assertRaisesRegex(RuntimeError, 'Finish native session cleanup'):
            self.service.update_saved()
        self.assert_update_preserved(before, {journal: data})
        self.assertFalse(list(self.service.base.glob('.package-*')))

    def test_detached_adapter_must_still_match_the_staged_package(self):
        cache, _ = self.verified_session_with_journals()
        before = (self.service.package / 'manifest.json').read_bytes()
        journal = cache / 'sharing.json'
        original = journal.read_bytes()
        with patch('sharingd.SharingdAgent.detached_matches', side_effect=[True, False]), \
                self.assertRaisesRegex(RuntimeError, 'Finish native session cleanup'):
            self.service.update_saved()
        self.assert_update_preserved(before, {journal: original})

    def test_selected_bridge_replacement_observes_backend_lease(self):
        from supervisor import backend_lease
        cache, _ = self.verified_session_with_journals()
        before = (self.service.package / 'manifest.json').read_bytes()
        journals = {path: path.read_bytes() for path in cache.glob('*.json')}
        with backend_lease(), self.assertRaises(BlockingIOError):
            self.service.prepare(self.config, replace_package=True)
        self.assert_update_preserved(before, journals)

    def missing_runtime_session(self, *, running=True):
        """The captured Wins state: an older sharingd job outlives its removed runtime."""
        import decoder_route
        from sharingd import ORIGINAL_PLIST, PROGRAM

        self.prepare()
        manifest = self.service.package / 'manifest.json'
        value = json.loads(manifest.read_text())
        value['support_revision'] = SUPPORT_REVISION - 1
        write_state(manifest, value)
        self.install_plist(self.service.definition(self.config, manifest=value))
        run = self.service.package / 'runtime/native-20261111-073111'
        run.mkdir(parents=True, mode=0o700)
        missing = run.parent / 'native-20261111-065931/backend-000001'
        birth = [42, os.getuid(), 100, 1]
        write_state(self.service.state, {'phase': 'running' if running else 'stopped',
                    'directory': str(run), 'supervisor_birth': birth})
        write_state(run / 'result.json', {
            'supervisor_birth': birth, 'launch_agent_restored': {'injected': False},
            'backend_cleanup': {'attempt': 0, 'cleanup_verified': False,
                                'cleanup_reason': 'ownership observation deferred'},
            'decoder_route': {'enabled': True},
            'decoder_cleanup': {'cleanup_verified': True, 'original_avc_restored': True}})
        cache = self.root / 'Library/Caches/Mirra'
        cache.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_state(cache / 'sharing.json', {'schema_version': 1,
            'controller_birth': [45, os.getuid(), 90, 1], 'directory': str(missing),
            'plist_sha256': 'a' * 64})
        original = {'path': str(ORIGINAL_PLIST), 'program': PROGRAM, 'injected': False}
        state = {'running': running, 'sharingd': {
            'path': str(missing / 'sharing.plist'), 'program': PROGRAM, 'injected': True,
            'environment': {'DYLD_INSERT_LIBRARIES': str(missing / 'keystore.dylib')},
            'stdout path': str(missing / 'sharingd.stdout.log'),
            'stderr path': str(missing / 'sharingd.stderr.log')}}

        def command(*arguments):
            self.assertEqual(arguments, ('bootout', self.service.target))
            state['running'] = False
            return subprocess.CompletedProcess([], 0)

        def sharing_command(*arguments, **options):
            if arguments[0] == 'bootout':
                state['sharingd'] = {}
            elif arguments[0] == 'bootstrap':
                self.assertEqual(arguments[-1], str(ORIGINAL_PLIST))
                state['sharingd'] = original
            else:
                self.fail('Unexpected sharingd mutation: ' + repr(arguments))
            return subprocess.CompletedProcess([], 0)

        contexts = ExitStack()
        self.addCleanup(contexts.close)
        contexts.enter_context(patch.object(self.service, 'registration', side_effect=lambda:
            {'pid': str(birth[0]), 'path': str(self.service.plist)} if state['running'] else {}))
        contexts.enter_context(patch.object(self.service, 'command', side_effect=command))
        contexts.enter_context(patch('installation.process_birth', side_effect=lambda pid:
            tuple(birth) if pid == birth[0] and state['running'] else None))
        contexts.enter_context(patch('sharingd.process_birth', return_value=None))
        contexts.enter_context(patch('supervisor.process_birth', return_value=None))
        contexts.enter_context(patch.object(decoder_route, 'CACHE', cache))
        contexts.enter_context(patch.object(decoder_route, 'JOURNAL', cache / 'decoder-route.json'))
        contexts.enter_context(patch('sharingd.service', side_effect=lambda *a, **kw: dict(state['sharingd'])))
        contexts.enter_context(patch('sharingd.launchctl', side_effect=sharing_command))
        contexts.enter_context(patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)))
        start = contexts.enter_context(patch.object(self.service, 'start', return_value={}))
        return cache, run, missing, state, start

    def test_stop_recovers_missing_runtime_after_the_old_support_process_ends(self):
        cache, run, missing, state, _ = self.missing_runtime_session()
        result = self.service.stop()
        self.assertFalse(state['running'])
        self.assertTrue(result['last_cleanup_verified'])
        self.assertTrue(self.service.status()['last_cleanup_verified'])
        self.assertFalse((cache / 'sharing.json').exists())
        self.assertFalse(missing.exists())
        record = json.loads((run / 'result.json').read_text())
        self.assertFalse(record['backend_cleanup']['cleanup_verified'])
        self.assertEqual(record['backend_cleanup']['cleanup_reason'], 'ownership observation deferred')
        self.assertTrue(record['cleanup_recovery']['backend_cleanup_verified'])

    def test_saved_update_recovers_the_missing_runtime_and_preserves_bridge_keys(self):
        cache, _, missing, _, start = self.missing_runtime_session()
        previous = load_config(self.service.package / 'config.json')
        credentials = {name: getattr(previous, name).read_bytes() for name in
                       ('identity_file', 'user_file', 'known_hosts_file', 'certificate_file')}
        self.service.update_saved()
        self.assertFalse(self.service.needs_update())
        self.assertFalse((cache / 'sharing.json').exists())
        self.assertFalse(missing.exists())
        start.assert_called_once()
        current = load_config(self.service.package / 'config.json')
        self.assertEqual(current, previous)
        for name, data in credentials.items():
            self.assertEqual(getattr(current, name).read_bytes(), data)

    def test_already_stopped_missing_runtime_can_be_replaced_with_the_selected_bridge(self):
        cache, _, missing, _, _ = self.missing_runtime_session(running=False)
        self.service.stop()
        selected = replace(self.config, transport='ssh')
        self.service.prepare(selected, replace_package=True)
        self.assertEqual(load_config(self.service.package / 'config.json').transport, 'ssh')
        self.assertFalse((cache / 'sharing.json').exists())
        self.assertFalse(missing.exists())

    def test_missing_runtime_update_preserves_an_unrecognized_sharingd_job(self):
        cache, _, _, state, start = self.missing_runtime_session()
        state['sharingd']['environment'] = {'DYLD_INSERT_LIBRARIES': '/another/adapter.dylib'}
        before = (self.service.package / 'manifest.json').read_bytes()
        journal = (cache / 'sharing.json').read_bytes()
        with self.assertRaises(RuntimeError):
            self.service.update_saved()
        self.assertEqual((self.service.package / 'manifest.json').read_bytes(), before)
        self.assertEqual((cache / 'sharing.json').read_bytes(), journal)
        self.assertFalse(list(self.service.base.glob('previous-*')))
        start.assert_not_called()

    def test_recovery_keeps_a_live_workspace_and_can_retry_after_its_lease_ends(self):
        from workspace import BrokerWorkspace, cleanup

        cache, run, _, state, start = self.missing_runtime_session()
        backend = run / 'backend-000001'
        backend.mkdir(mode=0o700)
        record = json.loads((run / 'result.json').read_text())
        record['backend_cleanup']['directory'] = backend.name
        write_state(run / 'result.json', record)
        workspace = BrokerWorkspace(backend)

        def release_workspace():
            workspace.close()
            if workspace.path.exists():
                cleanup(backend)

        self.addCleanup(release_workspace)
        before = (self.service.package / 'manifest.json').read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'workspace is still in use'):
            self.service.update_saved()
        self.assertEqual((self.service.package / 'manifest.json').read_bytes(), before)
        self.assertFalse((cache / 'sharing.json').exists())
        self.assertTrue(workspace.path.exists())
        self.assertFalse(self.service.status()['last_cleanup_verified'])
        start.assert_not_called()
        workspace.close()

        # Restoration proof cannot authorize cleanup after another job takes over.
        original = state['sharingd']
        state['sharingd'] = {'path': '/another/sharing.plist', 'program': '/usr/libexec/sharingd'}
        with self.assertRaisesRegex(RuntimeError, 'Original sharingd restoration is not verified'):
            self.service.update_saved()
        self.assertTrue(workspace.path.exists())
        self.assertEqual((self.service.package / 'manifest.json').read_bytes(), before)
        start.assert_not_called()

        state['sharingd'] = original
        self.service.update_saved()
        self.assertFalse(workspace.path.exists())
        self.assertFalse(self.service.needs_update())
        start.assert_called_once()
        previous, = self.service.base.glob('previous-*')
        recovered = json.loads((previous / 'runtime' / run.name / 'result.json').read_text())
        self.assertFalse(recovered['backend_cleanup']['cleanup_verified'])
        self.assertTrue(recovered['cleanup_recovery']['backend_cleanup_verified'])

    def test_restoration_proof_for_another_controller_cannot_mark_cleanup_verified(self):
        _, run, _, _, _ = self.missing_runtime_session(running=False)
        record = json.loads((run / 'result.json').read_text())
        record['cleanup_recovery'] = {'backend_cleanup_verified': True,
                                     'supervisor_birth': [42, os.getuid(), 90, 1]}
        write_state(run / 'result.json', record)
        self.assertFalse(self.service.status()['last_cleanup_verified'])

    def test_unavailable_gui_domain_keeps_package_and_all_recovery_journals(self):
        cache, _, _ = self.pending_session()
        before = (self.service.package / 'manifest.json').read_bytes()
        journals = {path: path.read_bytes() for path in cache.glob('*.json')}
        self.recovery_command.return_value = subprocess.CompletedProcess([], 125, '',
            'Could not print domain: 125: Domain does not support specified action')
        with self.assertRaisesRegex(RuntimeError, 'Cannot inspect CoreServicesUIAgent.*125'):
            self.service.update_saved()
        self.assert_update_preserved(before, journals)

    def test_live_backend_child_prevents_recovery_and_package_replacement(self):
        cache, _, _ = self.pending_session()
        before = (self.service.package / 'manifest.json').read_bytes()
        journals = {path: path.read_bytes() for path in cache.glob('*.json')}
        with patch('supervisor.process_birth', return_value=(44, os.getuid(), 100, 2)):
            with self.assertRaisesRegex(RuntimeError, 'backend children are still running'):
                self.service.update_saved()
        self.recovery_command.assert_not_called()
        self.assert_update_preserved(before, journals)

    def test_backend_session_lock_prevents_package_replacement(self):
        from supervisor import backend_lease
        cache, _, _ = self.pending_session()
        before = (self.service.package / 'manifest.json').read_bytes()
        journals = {path: path.read_bytes() for path in cache.glob('*.json')}
        with backend_lease(), self.assertRaises(BlockingIOError):
            self.service.update_saved()
        self.recovery_command.assert_not_called()
        self.assert_update_preserved(before, journals)

    def test_foreign_launch_runtime_is_preserved_during_update(self):
        cache, _, _ = self.pending_session()
        journal = cache / 'launch.json'
        record = json.loads(journal.read_text())
        record['directory'] = str(self.root / 'another-installation/runtime/native-test')
        write_state(journal, record)
        before = (self.service.package / 'manifest.json').read_bytes()
        journals = {path: path.read_bytes() for path in cache.glob('*.json')}
        with self.assertRaisesRegex(RuntimeError, 'outside this runtime directory'):
            self.service.update_saved()
        self.recovery_command.assert_not_called()
        self.assert_update_preserved(before, journals)

    def test_foreign_sharing_runtime_is_preserved_before_any_recovery(self):
        cache, _, _ = self.pending_session()
        directory = self.root / 'another-installation/runtime/native-test/backend-000001'
        directory.mkdir(parents=True, mode=0o700)
        journal = cache / 'sharing.json'
        record = json.loads(journal.read_text())
        record['directory'] = str(directory)
        write_state(journal, record)
        before = (self.service.package / 'manifest.json').read_bytes()
        journals = {path: path.read_bytes() for path in cache.glob('*.json')}
        with self.assertRaisesRegex(RuntimeError, 'belongs to another installation'):
            self.service.update_saved()
        self.recovery_command.assert_not_called()
        self.assert_update_preserved(before, journals)

    def test_live_decoder_guardian_preserves_unfinished_recovery(self):
        cache, _, _ = self.pending_session()
        before = (self.service.package / 'manifest.json').read_bytes()
        journals = {cache / name: (cache / name).read_bytes() for name in ('sharing.json', 'decoder-route.json')}
        with patch('decoder_route.process_birth', return_value=(43, os.getuid(), 100, 4)):
            with self.assertRaisesRegex(RuntimeError, 'still restoring AVConference'):
                self.service.update_saved()
        self.assertFalse((cache / 'launch.json').exists())
        self.assert_update_preserved(before, journals)

    def test_update_can_retry_after_partial_recovery_and_guardian_exit(self):
        cache, _, _ = self.pending_session()
        with patch('decoder_route.process_birth', return_value=(43, os.getuid(), 100, 4)):
            with self.assertRaisesRegex(RuntimeError, 'still restoring AVConference'):
                self.service.update_saved()
        self.assertFalse((cache / 'launch.json').exists())
        self.assertTrue((cache / 'decoder-route.json').exists())
        self.updated_start.assert_not_called()
        self.service.update_saved()
        self.assertFalse(any((cache / name).exists() for name in ('launch.json', 'sharing.json', 'decoder-route.json')))
        self.assertFalse(self.service.needs_update())
        self.updated_start.assert_called_once()

    def test_build341_upgrade_keeps_saved_bridge_and_launch_definition(self):
        self.prepare()
        path = self.service.package / 'manifest.json'
        manifest = json.loads(path.read_text())
        manifest['support_revision'] = 19
        manifest['files'].pop('scripts/startup.py')
        (self.service.package / 'scripts/startup.py').unlink()
        write_state(path, manifest)
        previous = load_config(self.service.package / 'config.json')
        definition = self.service.definition(previous)
        self.install_plist(self.service.definition(previous, manifest=manifest))
        self.assertTrue(self.service.needs_update())
        with patch.object(self.service, 'registration', return_value={}), \
                patch.object(self.service, 'stop', return_value={}) as stop, \
                patch.object(self.service, 'start', return_value={}), \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            self.service.update_saved()
        stop.assert_called_once()
        self.assertFalse(self.service.needs_update())
        self.assertEqual(load_config(self.service.package / 'config.json'), previous)
        self.assertEqual(plistlib.loads(self.service.plist.read_bytes()), definition)
        self.assertTrue((self.service.package / 'scripts/startup.py').is_file())

    def test_upgrade_preserves_a_foreign_login_definition(self):
        self.legacy_package()
        config = load_config(self.service.package / 'config.json')
        foreign = self.service.definition(config)
        foreign['ProgramArguments'][0] = '/another/controller'
        previous = self.install_plist(foreign)
        with patch.object(self.service, 'stop') as stop, \
             patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(RuntimeError, 'definition differs'):
                self.service.update_saved()
        stop.assert_not_called()
        self.assertEqual(self.service.plist.read_bytes(), previous)

    def test_package_replacement_waits_for_unregistered_supervisor_cleanup(self):
        self.prepare()
        birth = [42, os.getuid(), 100, 1]
        write_state(self.service.state, {'supervisor_birth': birth})
        with patch.object(self.service, 'registration', return_value={}), \
             patch('installation.process_birth', return_value=tuple(birth)), \
             patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(RuntimeError, 'Wait for native support cleanup'):
                self.service.prepare(replace_package=True)

    def test_failed_decoder_restoration_prevents_cleanup_verification(self):
        self.prepare()
        run = self.service.package / 'runtime/native-test'; run.mkdir(parents=True)
        birth = [42, os.getuid(), 100, 1]
        write_state(self.service.state, {'phase': 'stopped', 'directory': str(run), 'supervisor_birth': birth})
        record = {'backend_cleanup': {'cleanup_verified': True}, 'launch_agent_restored': True,
                  'decoder_route': {'enabled': True}, 'decoder_cleanup': {'cleanup_verified': False}}
        write_state(run / 'result.json', record)
        with patch.object(self.service, 'registration', return_value={}), patch('installation.process_birth', return_value=None):
            self.assertFalse(self.service.status()['last_cleanup_verified'])
            record['decoder_cleanup']['cleanup_verified'] = True
            write_state(run / 'result.json', record)
            self.assertTrue(self.service.status()['last_cleanup_verified'])

    def test_stop_waits_for_unregistered_supervisor_before_reporting_cleanup(self):
        self.prepare()
        run = self.service.package / 'runtime/native-test'; run.mkdir(parents=True)
        birth = [42, os.getuid(), 100, 1]
        write_state(self.service.state, {'phase': 'stopped', 'directory': str(run), 'supervisor_birth': birth})
        write_state(run / 'result.json', {'backend_cleanup': {'cleanup_verified': True}, 'launch_agent_restored': True})
        with patch.object(self.service, 'registration', return_value={}), \
             patch('installation.process_birth', side_effect=[tuple(birth), tuple(birth), None, None]), \
             patch('installation.time.sleep') as wait:
            value = self.service.stop()
        wait.assert_called_once()
        self.assertTrue(value['last_cleanup_verified'])

    def stage_cli_replacement(self, *, legacy_usb=False):
        self.prepare()
        manifest_path = self.service.package / 'manifest.json'
        old = json.loads(manifest_path.read_text())
        old['support_revision'] = 39
        old['files'].pop('build/' + CLI_NAME)
        (self.service.package / 'build' / CLI_NAME).unlink()
        write_state(manifest_path, old)
        definition = self.service.definition(self.config, manifest=old)
        if legacy_usb:
            definition['ProgramArguments'].append('--manage-usb')
        previous = self.install_plist(definition)
        with patch.object(self.service, 'registration', return_value={}), \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            self.service.prepare(replace_package=True)
        self.assertEqual(self.service.plist.read_bytes(), previous)
        return previous

    def test_cli_migration_refuses_a_registered_job(self):
        previous = self.stage_cli_replacement()
        with patch.object(self.service, 'registration', return_value={'state': 'running'}), \
                patch.object(self.service, 'start') as start:
            with self.assertRaisesRegex(RuntimeError, 'Stop the service'):
                self.service.install()
            start.assert_not_called()
        self.assertEqual(self.service.plist.read_bytes(), previous)
        self.assertFalse(list(self.service.base.glob('service.previous.*.plist')))

    def test_cli_migration_waits_for_an_unregistered_live_supervisor(self):
        previous = self.stage_cli_replacement()
        birth = [42, os.getuid(), 100, 3]
        write_state(self.service.state, {'supervisor_birth': birth})
        with patch.object(self.service, 'registration', return_value={}), \
                patch('installation.process_birth', return_value=tuple(birth)), \
                patch.object(self.service, 'start') as start:
            with self.assertRaisesRegex(RuntimeError, 'Wait for native support cleanup'):
                self.service.install()
            start.assert_not_called()
        self.assertEqual(self.service.plist.read_bytes(), previous)

    def test_install_refuses_changes_beyond_the_transport_flag(self):
        self.prepare()
        foreign = self.service.definition(replace(self.config, transport='ssh'))
        foreign['ProgramArguments'][0] = '/another/python'
        previous = self.install_plist(foreign)
        with patch.object(self.service, 'registration', return_value={}), \
                patch.object(self.service, 'start') as start:
            with self.assertRaisesRegex(RuntimeError, 'differs'):
                self.service.install()
            start.assert_not_called()
        self.assertEqual(self.service.plist.read_bytes(), previous)

    def test_interrupted_cli_install_preserves_original_and_can_retry(self):
        previous = self.stage_cli_replacement(legacy_usb=True)
        with patch.object(self.service, 'registration', return_value={}), \
                patch.object(self.service, 'start', return_value={}) as start:
            with patch('installation.os.replace', side_effect=OSError('simulated disk failure')):
                with self.assertRaisesRegex(OSError, 'simulated disk failure'):
                    self.service.install()
            start.assert_not_called()
            self.assertEqual(self.service.plist.read_bytes(), previous)
            backups = list(self.service.base.glob('service.previous.*.plist'))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), previous)
            self.assertEqual(list(self.service.plist.parent.iterdir()), [self.service.plist])
            self.service.install()
            start.assert_called_once()
        self.assertEqual(plistlib.loads(self.service.plist.read_bytes()), self.service.definition(self.config))

    def test_cli_install_rechecks_registration_before_replacement(self):
        previous = self.stage_cli_replacement()
        with patch.object(self.service, 'registration', side_effect=[{}, {'state': 'running'}]), \
                patch.object(self.service, 'start') as start:
            with self.assertRaisesRegex(RuntimeError, 'changed during installation'):
                self.service.install()
            start.assert_not_called()
        self.assertEqual(self.service.plist.read_bytes(), previous)

    def test_start_recovers_when_only_the_old_definition_remains(self):
        self.stage_cli_replacement()
        bootstrap = subprocess.CompletedProcess([], 0)
        with patch.object(self.service, 'registration', return_value={}), \
                patch.object(self.service, 'command', return_value=bootstrap) as command:
            self.service.start()
        command.assert_called_once_with('bootstrap', self.service.domain, str(self.service.plist))
        self.assertEqual(plistlib.loads(self.service.plist.read_bytes()), self.service.definition(self.config))

    def test_update_from_app_registered_support_returns_to_the_cli(self):
        self.prepare()
        app = self.root / 'Mirra.app'
        manifest_path = self.service.package / 'manifest.json'
        old = json.loads(manifest_path.read_text())
        old.update(support_revision=41, managed_app=str(app))
        write_state(manifest_path, old)
        saved_config = load_config(self.service.package / 'config.json')
        with patch.object(self.service, 'registration', return_value={}), \
                patch.object(self.service, 'background_action', return_value='not_registered') as manage, \
                patch.object(self.service, 'command', return_value=subprocess.CompletedProcess([], 0)) as launch, \
                patch('installation.subprocess.run', return_value=subprocess.CompletedProcess([], 0)):
            self.service.update_saved()
        manage.assert_called_once_with('unregister')
        launch.assert_called_once_with('bootstrap', self.service.domain, str(self.service.plist))
        self.assertIsNone(self.service.managed_app())
        self.assertEqual(load_config(self.service.package / 'config.json'), saved_config)
        self.assertEqual(plistlib.loads(self.service.plist.read_bytes()), self.service.definition(self.config))

    def test_first_install_does_not_clobber_a_concurrently_created_plist(self):
        self.prepare()
        with patch.object(self.service, 'start', return_value={}):
            self.service.install()
        previous = self.service.plist.read_bytes()
        with self.assertRaises(FileExistsError):
            self.service.write_definition({'Label': 'different'})
        self.assertEqual(self.service.plist.read_bytes(), previous)
        self.assertEqual(self.service.plist.stat().st_mode & 0o777, 0o600)

    def test_stale_supervisor_state_is_not_readiness(self):
        self.prepare()
        run = self.service.package / 'runtime/native-test'
        run.mkdir(parents=True)
        birth = [42, os.getuid(), 100, 3]
        write_state(self.service.state, {'phase': 'running', 'directory': str(run), 'supervisor_birth': birth})
        write_state(run / 'backend-status.json', {'phase': 'ready', 'attempt': 1, 'ready': True,
            'worker_birth': [43, os.getuid(), 100, 4]})
        with patch.object(self.service, 'registration', return_value={}), \
                patch('installation.process_birth', return_value=(42, os.getuid(), 200, 4)):
            status = self.service.status()
        self.assertFalse(status['native_launch_support_ready'])
        self.assertFalse(status['backend_ready'])

    def test_foreign_service_registration_is_not_stopped(self):
        reply = subprocess.CompletedProcess([], 0, 'path = /someone/else.plist\npid = 42\n', '')
        with patch.object(self.service, 'command', return_value=reply) as command:
            with self.assertRaisesRegex(RuntimeError, 'another configuration'):
                self.service.stop()
            self.assertEqual([c.args[0] for c in command.call_args_list], ['print'])


if __name__ == '__main__':
    unittest.main()
