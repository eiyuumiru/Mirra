"""Install and control per-user native support from a stable private directory."""
import argparse
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from configuration import ROOT, load_config
from bridgepaths import SETTINGS_ICONS
from processes import process_birth
from state import write_state
from compatibility import require_media_profile
from interpreter import copy_runtime, ENTRYPOINT
from supervisor import backend_lease, backend_children_stopped
from workspace import cleanup as cleanup_workspace
import activity

LABEL = 'local.mirra.agent'
ADAPTERS = ['keystore.dylib', 'media.dylib',
            'sockets.dylib', 'launch.dylib']
HOST_TOOLS = ['inspector']
CLI_NAME = 'mirra-cli'
SUPPORT_TOOLS = HOST_TOOLS + [CLI_NAME]
DECODER_ADAPTERS = ['decoder-route.dylib']
PACKAGE_ADAPTERS = ADAPTERS + DECODER_ADAPTERS
PACKAGE_SCHEMA = 5
CLI_SUPPORT_REVISION = 40
CERTIFICATE_LOCK_REVISION = 45
BRIDGE_UPDATE_REVISION = 47
SUPPORT_REVISION = 57
BRIDGE_UPDATE_FILES = ('build/endpoint', 'config/endpoint.plist')
RECOVERY_JOURNALS = {'launch.json': 'app launch', 'decoder-route.json': 'video decoder', 'sharing.json': 'sharing'}


class RecoveryPending(RuntimeError):
    """Keep the underlying error private while identifying the blocked step."""
    def __init__(self, journal, detail):
        super().__init__(detail)
        component = RECOVERY_JOURNALS[journal]
        self.message = (f'Mirra could not finish restoring {component} support on this Mac. '
                        'Quit iPhone Mirroring and retry. If this persists, keep the diagnostics.')


@contextmanager
def recovery_step(journal, operation):
    try:
        with activity.operation('Service', operation):
            yield
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise RecoveryPending(journal, str(error)) from error


class NativeService:
    def __init__(self, base=None, source=ROOT):
        self.base = Path(base or Path.home() / 'Library/Application Support/Mirra').resolve()
        self.source = Path(source).resolve()
        self.package = self.base / 'current'
        self.plist = Path.home() / 'Library/LaunchAgents' / (LABEL + '.plist')
        self.domain = f'gui/{os.getuid()}'
        self.target = self.domain + '/' + LABEL
        self.log = self.base / 'logs/service.log'
        self.state = self.base / 'service.json'

    def managed_app(self, manifest=None):
        """Recognize the app-managed registration used only by support revision 41."""
        if manifest is None:
            path = self.package / 'manifest.json'
            if not path.exists():
                return None
            self.private_file(path)
            manifest = json.loads(path.read_text())
        app = manifest.get('managed_app')
        if app is None:
            return None
        path = Path(app)
        if not path.is_absolute() or path.suffix != '.app':
            raise RuntimeError('Invalid installed Mirra app path')
        return path

    def background_action(self, action, app=None):
        app = app or self.managed_app()
        if app is None:
            raise RuntimeError('No Mirra app registered to manage background support')
        helper = app / 'Contents/MacOS/Mirra'
        reply = activity.run([str(helper), '--background-action', action], source='ServiceManagement',
                             capture_output=True, text=True, timeout=15, check=True)
        status = reply.stdout.strip()
        if status not in ('enabled', 'requires_approval', 'not_registered', 'not_found'):
            raise RuntimeError('Mirra did not return a background registration status')
        return status

    def command(self, *args):
        return activity.run(['launchctl', *args], source='launchctl', capture_output=True, text=True, timeout=15)

    def registration(self):
        reply = self.command('print', self.target)
        if reply.returncode:
            if 'Could not find service' in reply.stderr:
                return {}
            raise RuntimeError('Cannot inspect native support service: ' + reply.stderr.strip())
        values = {}
        for line in reply.stdout.splitlines():
            key, separator, value = line.strip().partition(' = ')
            if separator and key in {'path', 'program', 'pid', 'state', 'last exit code'}:
                values.setdefault(key, value)
        path = values.get('path', '')
        if path != str(self.plist) and not (
                path.startswith('(submitted by smd.') and self.managed_app() is not None
                and self.background_action('status') == 'enabled'):
            raise RuntimeError('The service label belongs to another configuration')
        return values

    def python(self):
        return str(self.package / 'python' / ENTRYPOINT)

    def definition(self, config, *, manifest=None):
        revision = SUPPORT_REVISION if manifest is None else manifest.get('support_revision', 0)
        if revision >= CLI_SUPPORT_REVISION:
            arguments = [str(self.package / 'build' / CLI_NAME), 'run-service']
        else:
            # Match older installed plists exactly so updates can verify ownership.
            arguments = [self.python(), '-E', '-s', '-B', str(self.package / 'scripts/native.py'),
                '--config', str(self.package / 'config.json'), '--launch-services',
                '--recover-backend', '--until-stopped', '--service-log', str(self.log),
                '--service-state', str(self.state)]
        return {'Label': LABEL, 'ProgramArguments': arguments,
            'WorkingDirectory': str(self.package), 'RunAtLoad': True, 'KeepAlive': True,
            'LimitLoadToSessionType': 'Aqua', 'ThrottleInterval': 10, 'ExitTimeOut': 120,
            'ProcessType': 'Background', 'Umask': 0o077,
            'StandardOutPath': str(self.log), 'StandardErrorPath': str(self.log)}

    def previous_definitions(self, config, manifest):
        definitions = []
        if manifest.get('support_revision', 0) < CLI_SUPPORT_REVISION:
            legacy = self.definition(config, manifest=manifest)
            legacy['ProgramArguments'].append('--manage-usb')
            definitions.append(legacy)
        if manifest.get('previous_definition'):
            definitions.append(manifest['previous_definition'])
        return definitions

    def validate_package(self):
        manifest = self.package / 'manifest.json'
        self.private_file(manifest)
        value = json.loads(manifest.read_text())
        if (value.get('schema_version') not in (4, PACKAGE_SCHEMA) or value.get('product') != 'Mirra' or value.get('package') != str(self.package)
                or not isinstance(value.get('files'), dict)):
            raise RuntimeError('Invalid Mirra package manifest')
        required = {'scripts/native.py', 'config.json'} | {'build/' + name for name in ADAPTERS + HOST_TOOLS}
        required |= {'python/' + ENTRYPOINT, 'python/manifest.json', 'python/licenses/LICENSE.cpython.txt'}
        if value['schema_version'] == PACKAGE_SCHEMA:
            required |= {'scripts/decoder.py', 'scripts/decoder_route.py', 'build/decoder-route.dylib'}
            if type(value.get('support_revision')) is not int or value['support_revision'] < 1:
                raise RuntimeError('Invalid Mirra support revision')
            if value['support_revision'] >= 20:
                required.add('scripts/startup.py')
            if value['support_revision'] >= CLI_SUPPORT_REVISION:
                required.add('build/' + CLI_NAME)
            if value['support_revision'] >= BRIDGE_UPDATE_REVISION:
                required.update(BRIDGE_UPDATE_FILES)
        if not required.issubset(value['files']):
            raise RuntimeError('Native support package is missing required files')
        for name, digest in value['files'].items():
            path = self.package / name
            if (not path.resolve().is_relative_to(self.package.resolve())
                    or '..' in Path(name).parts or Path(name).is_absolute()):
                raise RuntimeError('Package manifest contains an unexpected path')
            self.private_file(path)
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise RuntimeError('Installed support file changed: ' + name)
        return value

    def needs_update(self, manifest=None):
        value = manifest if manifest is not None else self.validate_package()
        return value.get('schema_version', 0) < PACKAGE_SCHEMA or value.get('support_revision', 0) < SUPPORT_REVISION

    def update_saved(self):
        """Upgrade recognized support, preserving its selected bridge and keys."""
        manifest = self.validate_package()
        if self.needs_update(manifest):
            with activity.operation('Service', 'check updated support'):
                self.validate_source()
            config = load_config(self.package / 'config.json')
            self.validate_saved_bridge(config)
            if self.plist.exists() or self.plist.is_symlink():
                self.private_file(self.plist)
                recognized = [self.definition(config, manifest=manifest), *self.previous_definitions(config, manifest)]
                if plistlib.loads(self.plist.read_bytes()) not in recognized:
                    raise RuntimeError('Existing support definition differs; it was preserved')
            elif not self.managed_app(manifest) and self.registration():
                raise RuntimeError('Registered support has no verified login definition; it was preserved')
            with activity.operation('Service', 'stop support for update'):
                self.stop()
            with activity.operation('Service', 'update support using saved bridge'):
                self.prepare(replace_package=True)
        return self.install()

    def recover_native_routes(self):
        """Reconcile leftover launch and decoder ownership under the backend lease."""
        from launcher import NativeLaunchAgent
        from sharingd import SharingdAgent
        import decoder_route

        runtime = self.package / 'runtime'
        cache = Path.home() / 'Library/Caches/Mirra'
        with recovery_step('sharing.json', 'check previous sharing support'):
            sharing = SharingdAgent().read_journal()
            if sharing is not None:
                previous = Path(sharing['directory'])
                if (previous.parent.parent != runtime or not previous.parent.name.startswith('native-')
                        or not previous.name.startswith('backend-')):
                    raise RuntimeError('Pending sharingd recovery belongs to another installation; it was preserved')
                if not backend_children_stopped(previous):
                    raise RuntimeError('Previous backend children are still running; package update was deferred')
        if (cache / 'launch.json').exists():
            with recovery_step('launch.json', 'recover previous app launch support'):
                NativeLaunchAgent.recover_abandoned(runtime_root=runtime)
        if (cache / 'decoder-route.json').exists():
            with recovery_step('decoder-route.json', 'recover previous decoder'):
                descriptor = decoder_route.acquire()
                os.close(descriptor)

    def recover_pending(self):
        """Restore a stopped installation before moving its journaled runtime."""
        cache = Path.home() / 'Library/Caches/Mirra'
        pending = any((cache / name).exists() for name in RECOVERY_JOURNALS)
        current = self.status()
        if not pending and (not current.get('run') or current.get('last_cleanup_verified')):
            return
        if current.get('registered') or current.get('supervisor_alive'):
            raise RuntimeError('Stop native support before recovering its previous session')
        from sharingd import SharingdAgent

        self.recover_native_routes()
        with recovery_step('sharing.json', 'recover previous sharing support'):
            # Cleanup could not be verified while stopping, so hand sharingd back
            # to Apple (a detached adapter included) to complete verification.
            recovered = SharingdAgent.recover_abandoned(restore_detached=True)
        if current.get('run'):
            self.record_cleanup_recovery(current, recovered)

    def record_cleanup_recovery(self, current, recovered):
        """Record fresh restoration proof without replacing the controller's failed report."""
        run = self.package / 'runtime' / current['run']
        path = run / 'result.json'
        if not path.exists():
            return
        self.private_file(path)
        data = json.loads(path.read_text())
        if data.get('supervisor_birth', current['supervisor_birth']) != current['supervisor_birth']:
            raise RuntimeError('Stopped cleanup report belongs to another controller')
        if recovered is None:
            recovery = data.get('cleanup_recovery', {})
            if recovery.get('supervisor_birth') != current['supervisor_birth']:
                return
            recovered = recovery.get('sharingd')
            if recovered is None:
                return
        from sharingd import service, is_original
        if recovered.get('original_restored') is not True or not is_original(service()):
            raise RuntimeError('Original sharingd restoration is not verified')
        previous = Path(recovered['directory'])
        if (previous.resolve() != previous or previous.parent.parent != self.package / 'runtime'
                or not previous.parent.name.startswith('native-') or not previous.name.startswith('backend-')):
            raise RuntimeError('Pending sharingd recovery belongs to another installation; it was preserved')
        directories = {previous}
        name = data.get('backend_cleanup', {}).get('directory')
        if name:
            if not isinstance(name, str) or Path(name).name != name or not name.startswith('backend-'):
                raise RuntimeError('Unexpected backend directory during stopped recovery')
            directories.add(run / name)
        workspaces = []
        recovery = {'backend_cleanup_verified': False,
            'supervisor_birth': current['supervisor_birth'], 'sharingd': recovered,
            'workspaces': workspaces, 'observed_at': datetime.now().isoformat()}
        data['cleanup_recovery'] = recovery
        # Keep restoration proof if a remaining child/lease defers workspace
        # cleanup: sharingd's journal has already been cleared at this point.
        write_state(path, data)
        for directory in sorted(directories):
            if not backend_children_stopped(directory):
                raise RuntimeError('Previous backend children are still running; cleanup was deferred')
            workspace = cleanup_workspace(directory)
            if workspace.get('reason') == 'lease_in_use':
                raise RuntimeError('Previous broker workspace is still in use; cleanup was deferred')
            workspaces.append({'directory': str(directory), **workspace})
        recovery['backend_cleanup_verified'] = True
        write_state(path, data)

    def validate_source(self):
        for name in ('native.py', 'decoder.py', 'decoder_route.py', 'startup.py'):
            if not (self.source / 'scripts' / name).is_file():
                raise RuntimeError('Updated support is incomplete; missing ' + name)
        for name in PACKAGE_ADAPTERS + SUPPORT_TOOLS:
            source = self.source / 'build' / name
            if not source.is_file():
                raise RuntimeError('Build the native support adapters first; missing ' + name)
            subprocess.run(['codesign', '--verify', str(source)], capture_output=True, check=True, timeout=10)
        for name in BRIDGE_UPDATE_FILES:
            if not (self.source / name).is_file():
                raise RuntimeError('Updated support is incomplete; missing ' + name)
        require_media_profile(self.source)

    @staticmethod
    def private_file(path):
        info = Path(path).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError('Expected a private, user-owned support file: ' + str(path))

    @staticmethod
    def validate_credentials(config):
        for attribute in ('token_file', 'certificate_file'):
            source = getattr(config, attribute)
            if not source.is_file() or not source.stat().st_size:
                raise RuntimeError('Backend provisioning is incomplete: ' + attribute)
        if not config.token_file.read_bytes().strip():
            raise RuntimeError('Backend provisioning is incomplete: token_file')

    @classmethod
    def validate_saved_bridge(cls, config):
        # SSH-era profiles have no service token. Never borrow a repository
        # default for another bridge when replacing an installed package.
        saved = json.loads(config.source.read_text())
        if not saved.get('backend', {}).get('service', {}).get('token_file'):
            raise RuntimeError('Pair with the Mirra Bridge service in Setup before updating this SSH-era installation; existing support was preserved')
        cls.validate_credentials(config)

    def require_stopped(self):
        if self.registration():
            raise RuntimeError('Stop the service before replacing its package')
        if self.state.exists():
            self.private_file(self.state)
            birth = json.loads(self.state.read_text())['supervisor_birth']
            if process_birth(birth[0]) == tuple(birth):
                raise RuntimeError('Wait for native support cleanup before replacing its package')

    def prepare(self, config=None, replace_package=False):
        if replace_package:
            with backend_lease():
                return self._prepare(config, replace_package)
        return self._prepare(config, replace_package)

    def _prepare(self, config, replace_package):
        os.umask(0o077)
        self.base.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.base.stat().st_uid != os.getuid() or self.base.stat().st_mode & 0o077:
            raise RuntimeError('Native support installation directory is not private')
        previous_definition = None
        using_saved = config is None
        if self.package.exists():
            installed_manifest = self.validate_package()
            if not replace_package:
                return {'package': str(self.package), 'already_prepared': True}
            self.require_stopped()
        if config is None:
            # Updating source must not reset a working bridge to repo defaults.
            config = load_config(self.package / 'config.json' if self.package.exists() else None)
        self.validate_source()
        explicit_profile = config.source.is_file() and isinstance(json.loads(config.source.read_text()).get('backend'), dict)
        if (using_saved and self.package.exists()) or explicit_profile:
            self.validate_saved_bridge(config)
        else:
            self.validate_credentials(config)
        if self.package.exists():
            # A verified stop describes the last run. Older journals can still
            # reference this runtime, independently of the detached adapter.
            self.recover_native_routes()
            # A new adapter, or a different bridge, needs Apple's sharingd back
            # first. An update that ships the identical adapter keeps the detached
            # one: a new sharingd process makes the iPhone ask for its passcode.
            from sharingd import SharingdAgent
            adapter = self.source / 'build' / 'keystore.dylib'
            keep_sharingd = (using_saved and adapter.is_file()
                             and SharingdAgent.detached_matches(hashlib.sha256(adapter.read_bytes()).hexdigest()))
            if keep_sharingd:
                activity.emit('Service', 'kept detached sharingd for update; adapter unchanged')
            else:
                with recovery_step('sharing.json', 'restore sharingd for update'):
                    SharingdAgent.restore_detached()
            old_config = load_config(self.package / 'config.json')
            previous_definition = self.definition(old_config, manifest=installed_manifest)
            if self.plist.exists() or self.plist.is_symlink():
                self.private_file(self.plist)
                existing = plistlib.loads(self.plist.read_bytes())
                if existing in self.previous_definitions(old_config, installed_manifest):
                    previous_definition = existing
        staging = Path(tempfile.mkdtemp(prefix='.package-', dir=self.base))
        try:
            files = []
            for source in sorted((self.source / 'scripts').glob('*.py')):
                target = staging / 'scripts' / source.name
                target.parent.mkdir(mode=0o700, exist_ok=True)
                shutil.copyfile(source, target)
                target.chmod(0o600)
                files.append(target.relative_to(staging))
            embedded = self.source / 'python'
            if not embedded.exists() and (self.package / 'python').exists():
                embedded = self.package / 'python'
            if not embedded.exists():
                embedded = self.source / 'build/Mirra.app/Contents/Resources/Support/python'
            if not embedded.exists():
                raise RuntimeError('Build Mirra.app before installing its background service')
            files.extend(path.relative_to(staging) for path in copy_runtime(embedded, staging / 'python'))
            for name in PACKAGE_ADAPTERS + SUPPORT_TOOLS:
                target = staging / 'build' / name
                target.parent.mkdir(mode=0o700, exist_ok=True)
                shutil.copyfile(self.source / 'build' / name, target)
                target.chmod(0o700)
                files.append(target.relative_to(staging))
            # Older or endpoint-only sources may lack the optional Settings pane.
            settings = ['build/' + name for name in ('settings', *SETTINGS_ICONS)
                        if (self.source / 'build' / name).is_file()]
            for name in (*BRIDGE_UPDATE_FILES, *settings):
                target = staging / name
                target.parent.mkdir(mode=0o700, exist_ok=True)
                shutil.copyfile(self.source / name, target)
                target.chmod(0o600)
                files.append(target.relative_to(staging))
            paths = {}
            # The token and certificate are required at runtime. SSH access files
            # are kept when present so a later setup can reuse the verified access.
            for attribute, name, required in [('token_file', 'token', True), ('certificate_file', 'certificate.der', True),
                                              ('user_file', 'user', False), ('identity_file', 'identity', False),
                                              ('known_hosts_file', 'known_hosts', False)]:
                source = getattr(config, attribute)
                if not source.is_file() or not source.stat().st_size:
                    if not required:
                        continue
                    raise RuntimeError('Backend provisioning is incomplete: ' + attribute)
                target = staging / 'private' / name
                target.parent.mkdir(mode=0o700, exist_ok=True)
                shutil.copyfile(source, target)
                target.chmod(0o600)
                files.append(target.relative_to(staging))
                paths[attribute] = self.package / 'private' / name
            installed = replace(config, **paths, runtime_directory=self.package / 'runtime/host')
            write_state(staging / 'config.json', installed.as_dict())
            files.append(Path('config.json'))
            manifest = {'schema_version': PACKAGE_SCHEMA, 'support_revision': SUPPORT_REVISION,
                'product': 'Mirra', 'package': str(self.package),
                'prepared_at': datetime.now().isoformat(), 'files': {
                    str(path): hashlib.sha256((staging / path).read_bytes()).hexdigest() for path in files}}
            if previous_definition is not None:
                manifest['previous_definition'] = previous_definition
            write_state(staging / 'manifest.json', manifest)
            subprocess.run([sys.executable, '-E', '-s', '-B', '-m', 'compileall', '-q', str(staging / 'scripts')], check=True, timeout=30)
            if previous_definition is not None:
                # Recheck after staging. Only the matching detached adapter can
                # survive moving the old runtime out of the way.
                self.require_stopped()
                for name in RECOVERY_JOURNALS:
                    if not os.path.lexists(Path.home() / 'Library/Caches/Mirra' / name):
                        continue
                    if name == 'sharing.json' and keep_sharingd:
                        with recovery_step(name, 'verify detached sharing support'):
                            if SharingdAgent.detached_matches(manifest['files']['build/keystore.dylib']):
                                continue
                    raise RecoveryPending(name, 'Finish native session cleanup before replacing the package')
                backup = self.base / ('previous-' + datetime.now().strftime('%Y%m%d-%H%M%S'))
                self.package.rename(backup)
            staging.rename(self.package)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        (self.base / 'logs').mkdir(mode=0o700, exist_ok=True)
        if not self.log.exists():
            self.log.touch(mode=0o600)
        self.private_file(self.log)
        review = self.base / 'service.plist'
        review.write_bytes(plistlib.dumps(self.definition(installed)))
        review.chmod(0o600)
        self.validate_package()
        return {'package': str(self.package), 'prepared_plist': str(review),
                'copied_files': len(files), 'login_enabled': False}

    def install(self):
        package = self.validate_package()
        config = load_config(self.package / 'config.json')
        definition = self.definition(config, manifest=package)
        previous = None
        backup = None
        if self.plist.exists() or self.plist.is_symlink():
            self.private_file(self.plist)
            previous = self.plist.read_bytes()
            old_definition = plistlib.loads(previous)
            if old_definition != definition:
                if old_definition not in self.previous_definitions(config, package):
                    raise RuntimeError('Existing service plist differs; inspect it before replacement')
                # A registered job, or a supervisor still restoring, is live.
                if self.registration():
                    raise RuntimeError('Stop the service before changing its launch definition')
                if self.state.exists():
                    self.private_file(self.state)
                    birth = json.loads(self.state.read_text())['supervisor_birth']
                    if process_birth(birth[0]) == tuple(birth):
                        raise RuntimeError('Wait for native support cleanup before changing its launch definition')
                descriptor, name = tempfile.mkstemp(prefix='service.previous.', suffix='.plist', dir=self.base)
                backup = Path(name)
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write(previous)
                    stream.flush()
                    os.fsync(stream.fileno())
                self.write_definition(definition, previous)
        else:
            self.write_definition(definition)
        result = self.start()
        if backup is not None:
            result['previous_plist'] = str(backup)
        return result

    def write_definition(self, definition, previous=None):
        """Publish a complete private plist; preserve the old file on failure."""
        self.plist.parent.mkdir(parents=True, exist_ok=True)
        descriptor, name = tempfile.mkstemp(prefix='.' + LABEL + '-', suffix='.plist', dir=self.plist.parent)
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(plistlib.dumps(definition))
                stream.flush()
                os.fsync(stream.fileno())
            if previous is None:
                # Unlike replace, this cannot clobber a concurrently created job.
                os.link(temporary, self.plist)
            else:
                self.private_file(self.plist)
                if self.plist.read_bytes() != previous or self.registration():
                    raise RuntimeError('Service definition changed during installation; retry after cleanup')
                os.replace(temporary, self.plist)
        finally:
            temporary.unlink(missing_ok=True)

    def start(self):
        manifest = self.validate_package()
        self.private_file(self.plist)
        config = load_config(self.package / 'config.json')
        current = plistlib.loads(self.plist.read_bytes())
        if current != self.definition(config, manifest=manifest):
            if current in self.previous_definitions(config, manifest):
                # Resume an upgrade interrupted between staging and writing the plist.
                return self.install()
            raise RuntimeError('Service plist no longer matches the installed package')
        if not self.registration():
            reply = self.command('bootstrap', self.domain, str(self.plist))
            if reply.returncode:
                raise RuntimeError('Cannot start native support: ' + reply.stderr.strip())
        return self.status()

    def stop(self):
        before = self.registration()
        birth = process_birth(int(before['pid'])) if before.get('pid') else None
        if birth is None and self.state.exists():
            self.private_file(self.state)
            saved = tuple(json.loads(self.state.read_text())['supervisor_birth'])
            if process_birth(saved[0]) == saved:
                birth = saved
        if before:
            if before.get('path') == str(self.plist) or self.managed_app() is None:
                reply = self.command('bootout', self.target)
                if reply.returncode:
                    raise RuntimeError('Cannot stop native support: ' + reply.stderr.strip())
            else:
                self.background_action('unregister')
        elif self.managed_app() is not None:
            self.background_action('unregister')
        deadline = time.monotonic() + 110
        while birth is not None and process_birth(birth[0]) == birth:
            if time.monotonic() > deadline:
                raise RuntimeError('Native support is still restoring; leave it running and inspect status')
            time.sleep(.2)
        # Inspect the installed controller's last report, not just job removal.
        current = self.status()
        if not current.get('last_cleanup_verified'):
            with activity.operation('Service', 'recover stopped support'):
                with backend_lease():
                    self.recover_pending()
            current = self.status()
        if birth is not None and not current.get('last_cleanup_verified'):
            raise RuntimeError('Service process ended but native cleanup is not verified; restart support to recover before removing it')
        return current

    def remove(self):
        if self.managed_app() is not None and not self.plist.exists():
            self.stop()
            from sharingd import SharingdAgent
            SharingdAgent.restore_detached()
            return {'login_enabled': False, 'package_preserved': str(self.package)}
        self.private_file(self.plist)
        manifest = self.validate_package()
        config = load_config(self.package / 'config.json')
        recognized = [self.definition(config, manifest=manifest), *self.previous_definitions(config, manifest)]
        if plistlib.loads(self.plist.read_bytes()) not in recognized:
            raise RuntimeError('Refusing to remove an unfamiliar service definition')
        self.stop()
        from sharingd import SharingdAgent
        with activity.operation('Service', 'restore sharingd'):
            SharingdAgent.restore_detached()
        self.plist.unlink()
        return {'login_enabled': False, 'package_preserved': str(self.package)}

    def status(self):
        registration = self.registration()
        value = {'installed': self.package.exists(), 'login_enabled': self.plist.exists(),
                 'registered': bool(registration), 'registration': registration,
                 'native_launch_support_ready': False, 'backend_ready': False}
        if not self.state.exists():
            return value
        self.private_file(self.state)
        state = json.loads(self.state.read_text())
        birth = state['supervisor_birth']
        alive = process_birth(birth[0]) == tuple(birth)
        value.update(supervisor_alive=alive, supervisor_birth=birth, phase=state['phase'])
        if state.get('startup_failure'):
            value['startup_failure'] = state['startup_failure']
        if 'directory' not in state:
            if state['phase'] not in ('startup_checks', 'waiting_for_mirroring_exit', 'startup_failed', 'stopped'):
                raise RuntimeError('Unexpected native startup state')
            value['last_cleanup_verified'] = bool(not alive and state.get('startup_cleanup_verified'))
            return value
        directory = Path(state['directory'])
        if directory.parent != self.package / 'runtime' or not directory.name.startswith('native-'):
            raise RuntimeError('Unexpected native support state directory')
        value.update(run=directory.name, supervisor_alive=alive, supervisor_birth=birth)
        if not alive:
            result = directory / 'result.json'
            if result.exists():
                data = json.loads(result.read_text())
                launch_clean = bool(data.get('launch_agent_restored')) or data.get('launch_agent_attempted') is False
                if 'launch_agent_attempted' not in data:
                    # Builds 341/342 save only the selected decoder decision
                    # when decoder.start() fails, before trying a launch agent.
                    # Accept that old record only with verified AVC restoration.
                    decoder = data.get('decoder_route', {})
                    launch_clean = launch_clean or (decoder.get('enabled') is True and 'ready' not in decoder
                        and not data.get('launch_agent')
                        and data.get('decoder_cleanup', {}).get('original_avc_restored') is True)
                recovery = data.get('cleanup_recovery', {})
                backend_clean = data.get('backend_cleanup', {}).get('cleanup_verified') or (
                    recovery.get('backend_cleanup_verified') is True
                    and recovery.get('supervisor_birth') == birth)
                value['last_cleanup_verified'] = bool(backend_clean
                    and launch_clean and not data.get('launch_agent_restore_error')
                    and not data.get('app_cleanup_error') and not data.get('decoder_restore_error')
                    and (not data.get('decoder_route', {}).get('enabled')
                         or data.get('decoder_cleanup', {}).get('cleanup_verified')))
            return value
        value['native_launch_support_ready'] = state['phase'] == 'running'
        decoder = state.get('decoder_route', {})
        if decoder.get('enabled'):
            # Startup state cannot establish that a later decoder process has
            # loaded the hook. Use the supervisor's current observation.
            decoder_path = directory / 'decoder-route.json'
            try:
                self.private_file(decoder_path)
                decoder = json.loads(decoder_path.read_text())
                decoder_ready = isinstance(decoder, dict) and decoder.get('ready') is True
            except (OSError, ValueError, RuntimeError):
                decoder_ready = False
            if not decoder_ready:
                value['native_launch_support_ready'] = False
        backend = directory / 'backend-status.json'
        if backend.exists():
            info = json.loads(backend.read_text())
            worker = info.get('worker_birth')
            value.update(backend_phase=info['phase'], backend_attempt=info['attempt'],
                backend_ready=bool(info.get('ready') and worker and process_birth(worker[0]) == tuple(worker)))
        return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'install', 'start', 'stop', 'status', 'remove'])
    parser.add_argument('--config')
    parser.add_argument('--replace', action='store_true', help='Archive a stopped package before preparing its replacement')
    args = parser.parse_args()
    service = NativeService()
    try:
        if (args.config or args.replace) and args.action not in ('prepare', 'install'):
            parser.error('--config and --replace apply only to prepare/install')
        if args.config and service.package.exists() and not args.replace:
            raise RuntimeError('A prepared configuration already exists. Stop support and use prepare --replace --config PATH to change it')
        if args.action == 'prepare':
            result = service.prepare(load_config(args.config) if args.config else None, args.replace)
        elif args.action == 'install':
            if args.config or args.replace or not service.package.exists():
                service.prepare(load_config(args.config) if args.config else None, args.replace)
                result = service.install()
            else:
                result = service.update_saved()
        else:
            result = getattr(service, args.action)()
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + '\n')


if __name__ == '__main__':
    main()
