#!/usr/bin/env python3
"""
TLCP Protocol Stack Performance Testing - Build Script

This script handles:
- Cloning protocol stack repositories
- Building with configurable optimization options
- Generating test certificates
- Cleaning build artifacts

Usage:
    python3 build.py --all                    # Clone, build, generate certs
    python3 build.py --clone                  # Clone repositories only
    python3 build.py --build                  # Build all stacks
    python3 build.py --build --enable-asm     # Build with assembly (not recommended)
    python3 build.py --build --stack gmssl    # Build specific stack
    python3 build.py --certs                  # Generate certificates only
    python3 build.py --clean                  # Clean build artifacts
    python3 build.py --clean-all              # Clean everything including source
"""

import os
import sys
import subprocess
import argparse
import shutil
import json
import platform
from pathlib import Path
from datetime import datetime

# Repository URLs
REPOS = {
    'gmssl': {
        'url': 'https://github.com/guanzhi/GmSSL.git',
        'dir': 'GmSSL',
        'type': 'cmake'
    },
    'tongsuo': {
        'url': 'https://github.com/Tongsuo-Project/Tongsuo.git',
        'dir': 'Tongsuo',
        'type': 'configure'
    },
    'openhitls': {
        'url': 'https://gitcode.com/openhitls/openhitls.git',
        'dir': 'openHiTLS',
        'type': 'cmake',
        'clone_args': ['--recurse-submodules']  # Required for submodules
    }
}

# Base directory (where this script is located)
BASE_DIR = Path(__file__).parent.absolute()

# Build configuration file
BUILD_CONFIG_FILE = BASE_DIR / 'build_config.json'

def detect_platform():
    """Detect current platform architecture"""
    machine = platform.machine().lower()

    # Normalize architecture names
    if machine in ('x86_64', 'amd64'):
        return 'x86_64'
    elif machine in ('aarch64', 'arm64'):
        return 'aarch64'
    elif machine.startswith('arm'):
        return 'armv7l'
    else:
        return machine

def is_x86_64(arch):
    """Check if platform is x86_64"""
    return arch == 'x86_64'

def is_arm(arch):
    """Check if platform is ARM (aarch64 or armv7l)"""
    return arch in ('aarch64', 'armv7l')

def generate_build_config(enable_asm=True, arch=None):
    """
    Generate build configuration based on platform and build options

    Args:
        enable_asm: Whether assembly optimization is enabled (default: True)
        arch: Platform architecture (auto-detected if None)

    Returns:
        Dictionary containing build configuration for each stack
    """
    if arch is None:
        arch = detect_platform()

    config = {}

    # GmSSL configuration
    # Note: All assembly options default to OFF in CMakeLists.txt
    # x86_64 assembly has symbol prefix issues on Linux, using pure C
    if enable_asm:
        if is_x86_64(arch):
            config['gmssl'] = {
                'sm4_asm': False,       # Pure C (assembly disabled on x86_64 Linux)
                'sm3_asm': False,       # Pure C (assembly disabled on x86_64 Linux)
                'sm2_asm': False        # Pure C (assembly has symbol conflicts)
            }
        elif arch == 'aarch64':
            config['gmssl'] = {
                'sm4_asm': True,        # Has ENABLE_SM4_ARM64
                'sm3_asm': True,        # Has ENABLE_SM3_ARM64
                'sm2_asm': True         # Has ENABLE_SM2_ARM64 (sm2_z256_arm64.S)
            }
        elif arch == 'armv7l':
            config['gmssl'] = {
                'sm4_asm': False,       # Only ARM64 supported
                'sm3_asm': False,       # Only ARM64 supported
                'sm2_asm': False        # Only ARM64 supported
            }
        else:
            config['gmssl'] = {
                'sm4_asm': False,
                'sm3_asm': False,
                'sm2_asm': False
            }
    else:
        # Pure C implementation (CMake default when no ENABLE_* flags are set)
        config['gmssl'] = {
            'sm4_asm': False,
            'sm3_asm': False,
            'sm2_asm': False
        }

    # Tongsuo configuration
    # ./config enable-ntls auto-detects platform and enables available assembly
    if is_x86_64(arch):
        config['tongsuo'] = {
            'sm4_asm': False,       # Only ARM assembly available (sm4-armv8.S)
            'sm3_asm': False,       # Only ARM assembly available (sm3-armv8.S)
            'sm2_asm': False        # Pure C (ecp_sm2p256.c), uses 128-bit GCC optimizations
        }
    elif arch == 'aarch64':
        config['tongsuo'] = {
            'sm4_asm': enable_asm,  # Has sm4-armv8.pl, enabled by default with ./config
            'sm3_asm': enable_asm,  # Has sm3-armv8.pl, enabled by default with ./config
            'sm2_asm': False        # Pure C (ecp_sm2p256.c), no assembly for any platform
        }
    elif arch == 'armv7l':
        config['tongsuo'] = {
            'sm4_asm': False,       # Only aarch64 assembly available
            'sm3_asm': False,       # Only aarch64 assembly available
            'sm2_asm': False        # Pure C implementation
        }
    else:
        config['tongsuo'] = {
            'sm4_asm': False,
            'sm3_asm': False,
            'sm2_asm': False
        }

    # OpenHiTLS configuration
    # OpenHiTLS uses build_hitls.sh which auto-detects platform and enables asm by default
    # With --enable-asm: uses platform-specific assembly (x86_64/armv8)
    # Without --enable-asm: builds with pure_c (no assembly)
    if enable_asm:
        if is_x86_64(arch):
            config['openhitls'] = {
                'sm4_asm': True,        # Has crypt_sm4_x86_64.S
                'sm3_asm': True,        # Has sm3_x86_64.s
                'sm2_asm': True         # Has elliptic curve optimizations
            }
        elif is_arm(arch):
            config['openhitls'] = {
                'sm4_asm': True,        # Has crypt_sm4_armv8.S
                'sm3_asm': True,        # Has sm3_armv7.S, sm3_armv8.S
                'sm2_asm': True         # Has elliptic curve optimizations
            }
        else:
            config['openhitls'] = {
                'sm4_asm': False,
                'sm3_asm': False,
                'sm2_asm': False
            }
    else:
        # Pure C implementation (pure_c parameter to build_hitls.sh)
        config['openhitls'] = {
            'sm4_asm': False,
            'sm3_asm': False,
            'sm2_asm': False
        }

    return config

def save_build_config(config_data, arch=None):
    """Save build configuration to JSON file"""
    if arch is None:
        arch = detect_platform()

    config_data['build_timestamp'] = datetime.now().isoformat()
    config_data['platform'] = arch

    with open(BUILD_CONFIG_FILE, 'w') as f:
        json.dump(config_data, f, indent=2, ensure_ascii=False)

    print(f"\n[CONFIG] Build configuration saved to {BUILD_CONFIG_FILE}")
    print(f"[CONFIG] Platform: {arch}")

def load_build_config():
    """Load build configuration from JSON file"""
    if not BUILD_CONFIG_FILE.exists():
        return None

    try:
        with open(BUILD_CONFIG_FILE, 'r') as f:
            return json.load(f)
    except:
        return None

def run_command(cmd, cwd=None, shell=False, check=True):
    """Run a shell command and return the result"""
    if isinstance(cmd, str) and not shell:
        cmd = cmd.split()

    print(f"[CMD] {' '.join(cmd) if isinstance(cmd, list) else cmd}")

    try:
        result = subprocess.run(
            cmd,
            cwd=cwd or BASE_DIR,
            shell=shell,
            check=check,
            capture_output=True,
            text=True
        )
        if result.stdout:
            print(result.stdout)
        return result
    except subprocess.CalledProcessError as e:
        print(f"[ERROR] Command failed with exit code {e.returncode}")
        if e.stdout:
            print(f"STDOUT: {e.stdout}")
        if e.stderr:
            print(f"STDERR: {e.stderr}")
        if check:
            raise
        return None

def clone_repositories(specific_stack=None):
    """Clone protocol stack repositories"""
    print("\n" + "="*70)
    print("CLONING PROTOCOL STACK REPOSITORIES")
    print("="*70)

    stacks_to_clone = [specific_stack] if specific_stack else REPOS.keys()

    for stack_name in stacks_to_clone:
        if stack_name not in REPOS:
            print(f"[ERROR] Unknown stack: {stack_name}")
            continue

        repo_info = REPOS[stack_name]
        repo_dir = BASE_DIR / repo_info['dir']

        print(f"\n[{stack_name.upper()}] Cloning {repo_info['url']}")

        if repo_dir.exists():
            print(f"[SKIP] {repo_dir} already exists")
            continue

        # Clone the repository
        clone_cmd = ['git', 'clone']
        # Add extra clone arguments if specified (e.g., --recurse-submodules)
        if 'clone_args' in repo_info:
            clone_cmd.extend(repo_info['clone_args'])
        clone_cmd.extend([repo_info['url'], repo_info['dir']])

        run_command(clone_cmd)
        print(f"[SUCCESS] Cloned {stack_name}")

    print("\n[DONE] Repository cloning completed")

def build_gmssl(enable_asm=True):
    """Build GmSSL

    GmSSL uses CMake with explicit ENABLE_* flags for assembly optimizations.
    All assembly options default to OFF in CMakeLists.txt.

    Args:
        enable_asm: Enable assembly optimizations (default: True)
                    - x86_64: Enables ENABLE_SM2_AMD64 (SM2 only)
                    - ARM64: Enables ENABLE_SM2_ARM64, ENABLE_SM3_ARM64, ENABLE_SM4_ARM64
                    - SM4 AESNI is never enabled (degrades performance)
    """
    print("\n" + "-"*70)
    print("Building GmSSL")
    print("-"*70)

    gmssl_dir = BASE_DIR / 'GmSSL'
    build_dir = gmssl_dir / 'build'

    if not gmssl_dir.exists():
        print("[ERROR] GmSSL directory not found. Run with --clone first.")
        return False

    # Clean build directory
    if build_dir.exists():
        shutil.rmtree(build_dir)
    build_dir.mkdir()

    # Detect platform
    arch = detect_platform()

    # Configure CMake arguments
    cmake_args = ['cmake', '..']

    if enable_asm:
        if is_x86_64(arch):
            # Note: GmSSL's x86_64 assembly has symbol prefix issues on Linux
            # Disabling assembly on x86_64 for now, use pure C implementation
            print("[INFO] GmSSL: Using pure C implementation on x86_64")
            print("[INFO] Note: Assembly optimization disabled due to symbol prefix conflicts")
        elif arch == 'aarch64':
            # Enable all ARM64 assembly optimizations
            cmake_args.extend([
                '-DENABLE_SM2_ARM64=ON',
                '-DENABLE_SM3_ARM64=ON',
                '-DENABLE_SM4_ARM64=ON'
            ])
            print("[INFO] GmSSL: Enabling ARM64 assembly optimizations (SM2/SM3/SM4)")
        else:
            print(f"[INFO] GmSSL: No assembly optimization available for {arch}, using pure C")
    else:
        print("[INFO] GmSSL: Building with pure C implementation (default CMake config)")

    print(f"\n[CONFIGURE] Configuration command: {' '.join(cmake_args)}")
    run_command(cmake_args, cwd=build_dir)

    # Build
    run_command(['cmake', '--build', '.', '-j4'], cwd=build_dir)

    print("[SUCCESS] GmSSL built successfully")
    return True

def build_tongsuo(enable_asm=True):
    """Build Tongsuo

    Tongsuo uses ./config script which auto-detects platform and enables assembly.

    Args:
        enable_asm: Enable assembly optimizations (default: True)
                    - ARM64: SM4 and SM3 assembly (sm4-armv8.S, sm3-armv8.S)
                    - x86_64: No SM algorithm assembly (pure C)
                    - SM2: Pure C on all platforms
    """
    print("\n" + "-"*70)
    print("Building Tongsuo")
    print("-"*70)

    tongsuo_dir = BASE_DIR / 'Tongsuo'

    if not tongsuo_dir.exists():
        print("[ERROR] Tongsuo directory not found. Run with --clone first.")
        return False

    # Clean
    run_command(['make', 'clean'], cwd=tongsuo_dir, check=False)

    # Detect platform
    arch = detect_platform()

    # Configure
    config_args = ['./config', 'enable-ntls']

    if not enable_asm:
        config_args.append('no-asm')
        print("[INFO] Tongsuo: Building with pure C implementation (no-asm)")
    else:
        if arch == 'aarch64':
            print("[INFO] Tongsuo: Enabling ARM64 assembly (SM4, SM3)")
            print("[INFO] Note: SM2 uses pure C on all platforms")
        else:
            print("[INFO] Tongsuo: No SM algorithm assembly for x86_64, using pure C")
            print("[INFO] Note: ./config auto-detects platform, no explicit flags needed")

    print(f"\n[CONFIGURE] Configuration command: {' '.join(config_args)}")
    run_command(config_args, cwd=tongsuo_dir)

    # Build
    run_command(['make', '-j4'], cwd=tongsuo_dir)

    print("[SUCCESS] Tongsuo built successfully")
    return True

def build_openhitls(enable_asm=True):
    """Build OpenHiTLS using configure.py + cmake"""
    print("\n" + "-"*70)
    print("Building OpenHiTLS")
    print("-"*70)

    openhitls_dir = BASE_DIR / 'openHiTLS'
    build_dir = openhitls_dir / 'build'

    if not openhitls_dir.exists():
        print("[ERROR] OpenHiTLS directory not found. Run with --clone first.")
        return False

    # Clean build directory
    if build_dir.exists():
        shutil.rmtree(build_dir)
    build_dir.mkdir()

    # Determine asm_type based on platform and enable_asm flag
    arch = detect_platform()
    asm_type = None

    if enable_asm:
        # Enable assembly optimization
        if is_x86_64(arch):
            asm_type = 'x8664'
            print("[INFO] OpenHiTLS: Enabling x86_64 assembly optimization (--asm_type x8664)")
        elif arch == 'aarch64':
            asm_type = 'armv8'
            print("[INFO] OpenHiTLS: Enabling ARMv8 assembly optimization (--asm_type armv8)")
        elif arch == 'armv7l':
            asm_type = 'armv7'
            print("[INFO] OpenHiTLS: Enabling ARMv7 assembly optimization (--asm_type armv7)")
        else:
            print(f"[INFO] OpenHiTLS: No assembly optimization available for {arch}, using C implementation")
    else:
        print("[INFO] OpenHiTLS: Building with pure C implementation (no assembly)")

    # Build configure.py command
    configure_args = [
        'python3', '../configure.py',
        '--enable', 'hitls_bsl', 'hitls_crypto', 'hitls_tls', 'hitls_pki', 'hitls_auth',
        '--lib_type', 'static',
        '--bits', '64',
        '--system', 'linux'
    ]

    if asm_type:
        configure_args.extend(['--asm_type', asm_type])

    configure_cmd_str = ' '.join(configure_args)
    print(f"\n[CONFIGURE] Configuration command: {configure_cmd_str}")
    run_command(configure_args, cwd=build_dir)

    # Run cmake to generate build files
    cmake_args = ['cmake', '..']
    print(f"\n[CMAKE] CMake command: {' '.join(cmake_args)}")
    run_command(cmake_args, cwd=build_dir)

    # Build
    print("\n[BUILD] Building OpenHiTLS...")
    run_command(['make', '-j4'], cwd=build_dir)

    print("[SUCCESS] OpenHiTLS built successfully")
    return True

def build_test_programs():
    """Build test programs using top-level Makefile"""
    print("\n" + "-"*70)
    print("Building Test Programs")
    print("-"*70)

    test_programs_dir = BASE_DIR / 'test_programs'

    if not test_programs_dir.exists():
        print("[ERROR] test_programs directory not found")
        return False

    makefile = test_programs_dir / 'Makefile'
    if not makefile.exists():
        print("[ERROR] test_programs/Makefile not found")
        return False

    # Clean first
    print("\n[CLEAN] Cleaning old test programs...")
    run_command(['make', 'clean'], cwd=test_programs_dir, check=False)

    # Build all (common first, then stacks)
    print("\n[BUILD] Building all test programs...")
    run_command(['make', '-j4'], cwd=test_programs_dir)

    print("\n[SUCCESS] Test programs built successfully")
    return True

def build_all_stacks(enable_asm=True, specific_stack=None):
    """Build protocol stacks and test programs

    Args:
        enable_asm: Enable assembly optimization (default: True)
        specific_stack: Build specific stack only (optional)
    """
    print("\n" + "="*70)
    print("BUILDING PROTOCOL STACKS")
    if enable_asm:
        print("Assembly Optimization: ENABLED (Default - Auto-detected per platform)")
    else:
        print("Assembly Optimization: DISABLED (Pure C implementation)")
    print("="*70)

    build_functions = {
        'gmssl': build_gmssl,
        'tongsuo': build_tongsuo,
        'openhitls': build_openhitls
    }

    stacks_to_build = [specific_stack] if specific_stack else build_functions.keys()

    success = True
    for stack_name in stacks_to_build:
        if stack_name not in build_functions:
            print(f"[ERROR] Unknown stack: {stack_name}")
            success = False
            continue

        if not build_functions[stack_name](enable_asm):
            success = False

    if success and not specific_stack:
        # Build test programs
        if not build_test_programs():
            success = False

    # Save build configuration
    if success:
        # Dynamically detect platform and generate accurate configuration
        arch = detect_platform()
        build_config = generate_build_config(enable_asm, arch)
        save_build_config(build_config, arch)
        print("\n[DONE] Build completed successfully")
    else:
        print("\n[ERROR] Build completed with errors")

    return success

def generate_certificates():
    """Generate test certificates"""
    print("\n" + "="*70)
    print("GENERATING TEST CERTIFICATES")
    print("="*70)

    certs_dir = BASE_DIR / 'certs'
    gen_script = certs_dir / 'gen_certs.sh'

    if not gen_script.exists():
        print(f"[ERROR] Certificate generation script not found: {gen_script}")
        return False

    # Make script executable
    os.chmod(gen_script, 0o755)

    # Run certificate generation
    run_command(['./gen_certs.sh'], cwd=certs_dir)

    print("\n[SUCCESS] Certificates generated successfully")
    print(f"Certificate directory: {certs_dir}")

    return True

def clean_build_artifacts():
    """Clean build artifacts but keep source code"""
    print("\n" + "="*70)
    print("CLEANING BUILD ARTIFACTS")
    print("="*70)

    # Clean protocol stacks
    build_dirs = [
        BASE_DIR / 'GmSSL' / 'build',
        BASE_DIR / 'openHiTLS' / 'build',
    ]

    for build_dir in build_dirs:
        if build_dir.exists():
            print(f"[CLEAN] Removing {build_dir}")
            shutil.rmtree(build_dir)

    # Clean Tongsuo
    tongsuo_dir = BASE_DIR / 'Tongsuo'
    if tongsuo_dir.exists():
        print(f"[CLEAN] Running make clean in {tongsuo_dir}")
        run_command(['make', 'clean'], cwd=tongsuo_dir, check=False)

    # Clean test programs
    test_dirs = ['gmssl', 'tongsuo', 'openhitls', 'common']
    for test_dir in test_dirs:
        test_path = BASE_DIR / 'test_programs' / test_dir
        if test_path.exists() and (test_path / 'Makefile').exists():
            print(f"[CLEAN] Running make clean in {test_path}")
            run_command(['make', 'clean'], cwd=test_path, check=False)

    # Clean results
    results_dir = BASE_DIR / 'results'
    if results_dir.exists():
        print(f"[CLEAN] Removing {results_dir}")
        shutil.rmtree(results_dir)

    # Clean reports (both old and new naming schemes)
    import glob as glob_module
    old_reports = list(BASE_DIR.glob('PERFORMANCE_REPORT_*.md')) + list(BASE_DIR.glob('COMPLETE_PERFORMANCE_REPORT.md'))
    for report_file in old_reports:
        if report_file.exists():
            print(f"[CLEAN] Removing {report_file.name}")
            report_file.unlink()

    print("\n[DONE] Build artifacts cleaned")

def clean_all():
    """Clean everything including source code"""
    print("\n" + "="*70)
    print("CLEANING EVERYTHING (INCLUDING SOURCE CODE)")
    print("="*70)

    # First clean build artifacts
    clean_build_artifacts()

    # Remove source directories
    for repo_info in REPOS.values():
        repo_dir = BASE_DIR / repo_info['dir']
        if repo_dir.exists():
            print(f"[CLEAN] Removing {repo_dir}")
            shutil.rmtree(repo_dir)

    # Remove certificates (except generation script)
    certs_dir = BASE_DIR / 'certs'
    if certs_dir.exists():
        for item in certs_dir.iterdir():
            if item.name != 'gen_certs.sh' and item.name != '.gitkeep':
                print(f"[CLEAN] Removing {item}")
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()

    print("\n[DONE] Complete cleanup finished")

def main():
    parser = argparse.ArgumentParser(
        description='TLCP Protocol Stack Performance Testing - Build Script',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --all                    # Clone, build (with asm), and generate certificates
  %(prog)s --clone                  # Clone repositories only
  %(prog)s --build                  # Build all stacks with assembly optimization (default)
  %(prog)s --build --no-asm         # Build with pure C implementation (no assembly)
  %(prog)s --build --stack gmssl    # Build GmSSL only (with asm)
  %(prog)s --certs                  # Generate certificates only
  %(prog)s --clean                  # Clean build artifacts
  %(prog)s --clean-all              # Clean everything including source
        """
    )

    parser.add_argument('--clone', action='store_true',
                       help='Clone protocol stack repositories')
    parser.add_argument('--build', action='store_true',
                       help='Build protocol stacks and test programs (default: with assembly)')
    parser.add_argument('--certs', action='store_true',
                       help='Generate test certificates')
    parser.add_argument('--clean', action='store_true',
                       help='Clean build artifacts (keep source code)')
    parser.add_argument('--clean-all', action='store_true',
                       help='Clean everything including source code')
    parser.add_argument('--all', action='store_true',
                       help='Run all steps: clone, build (with asm), generate certs')
    parser.add_argument('--no-asm', action='store_true',
                       help='Disable assembly optimization (use pure C implementation)')
    parser.add_argument('--stack', choices=['gmssl', 'tongsuo', 'openhitls'],
                       help='Specify a specific stack to operate on')

    args = parser.parse_args()

    # Show help if no arguments provided
    if len(sys.argv) == 1:
        parser.print_help()
        return 0

    # Handle clean operations first
    if args.clean_all:
        clean_all()
        return 0

    if args.clean:
        clean_build_artifacts()
        return 0

    # Handle --all flag
    if args.all:
        args.clone = True
        args.build = True
        args.certs = True

    success = True

    # Execute requested operations
    if args.clone:
        clone_repositories(args.stack)

    if args.build:
        # Default: enable assembly optimization (unless --no-asm is specified)
        enable_asm = not args.no_asm
        if not build_all_stacks(enable_asm, args.stack):
            success = False

    if args.certs:
        if not generate_certificates():
            success = False

    if success:
        print("\n" + "="*70)
        print("✅ ALL OPERATIONS COMPLETED SUCCESSFULLY")
        print("="*70)
        if args.all or (args.build and args.certs):
            print("\nNext steps:")
            print("  1. Run performance tests:  ./run_all_tests.sh")
            print("  2. View results:           cat PERFORMANCE_REPORT_*.md")
        return 0
    else:
        print("\n" + "="*70)
        print("❌ SOME OPERATIONS FAILED")
        print("="*70)
        return 1

if __name__ == '__main__':
    sys.exit(main())
