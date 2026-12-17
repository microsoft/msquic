# Building MsQuic

First, clone the repo recursively: `git clone --recurse-submodules https://github.com/microsoft/msquic.git`

For existing repositories, run `git submodule update --init --recursive` to get all the submodules.

## vcpkg dependencies

Native package dependencies and version overrides are declared in the root
`vcpkg.json`. The root `vcpkg-configuration.json` selects the public vcpkg Git
registry and pins its baseline independently of the installed vcpkg checkout.
GoogleTest is selected by the `tests` feature when `QUIC_BUILD_TEST=ON`.

To use the pinned dependencies, set `VCPKG_ROOT` to a bootstrapped vcpkg
installation before building. Linux builds also need `pkg-config`.
CMake selects the toolchain. `build.ps1` supplies the dependency triplet for
Windows CRT settings and Linux/Android cross-targets; other native builds use
vcpkg's automatic detection. Direct CMake builds must specify a matching triplet
when the defaults are unsuitable, such as `-DVCPKG_TARGET_TRIPLET=x64-windows-static`
for Windows with the default static/partial-static CRT.

With `VCPKG_ROOT` unset, CMake uses normal `find_package` discovery without
restoring the manifest. Install the dependencies for the selected build yourself;
for example, Alpine packages use `gtest-dev` to provide `GTest::gtest` for tests.

vcpkg restores packages during configuration into `vcpkg_installed` in the build
directory. vcpkg automatically fetches and caches the registry metadata; network
access is required when the needed metadata or packages are not already cached.
Users do not need to update their vcpkg checkout to match the registry baseline.
Use a fresh build directory when changing toolchains or triplets. See the
[vcpkg CMake documentation](https://learn.microsoft.com/vcpkg/users/buildsystems/cmake-integration).

# Source Code

The source (found in the `src` directory) is divided into several directories:

  * `bin` - Packages up all static libraries into the platform specific binaries.
  * `core` - Platform independent code that implements the QUIC protocol.
  * `inc` - Header files used by all the other directories.
  * `manifest` - Windows [ETW manifest](https://docs.microsoft.com/en-us/windows/win32/wes/writing-an-instrumentation-manifest) and related files.
  * `platform` - Platform specific code for OS types, sockets and TLS.
  * `test` - Test code for the MsQuic API / protocol.
  * `tools` - Tools for exercising MsQuic.

# PowerShell Usage

MsQuic uses several cross-platform PowerShell scripts to simplify build and test operations. The latest PowerShell will need to be installed for them to work. These scripts are the **recommended** way to build and test MsQuic, but they are **not required**. If you prefer to use CMake directly, please scroll down to the end of this page and start with the **Building with CMake** instructions.

## Install on Windows

You can install the latest PowerShell on Windows by running the following **PowerShell** script or read the complete instructions [here](https://docs.microsoft.com/en-us/powershell/scripting/install/installing-powershell-core-on-windows).

```PowerShell
iex "& { $(irm https://aka.ms/install-powershell.ps1) } -UseMSI"
```

Then you will need to **manually** launch "PowerShell 7" to continue. This install does not replace the built-in version of PowerShell.

## Install on Linux

You can find the full installation instructions for PowerShell on Linux [here](https://docs.microsoft.com/en-us/powershell/scripting/install/installing-powershell-core-on-linux?). For Ubuntu you can run the following:

```sh
# Update the list of packages
sudo apt-get update

# Install pre-requisite packages.
sudo apt-get install -y wget apt-transport-https software-properties-common

# Get the version of Ubuntu
source /etc/os-release

# Download the Microsoft repository keys
wget -q https://packages.microsoft.com/config/ubuntu/$VERSION_ID/packages-microsoft-prod.deb

# Register the Microsoft repository keys
sudo dpkg -i packages-microsoft-prod.deb

# Delete the Microsoft repository keys file
rm packages-microsoft-prod.deb

# Update the list of packages after we added packages.microsoft.com
sudo apt-get update

###################################
# Install PowerShell
sudo apt-get install -y powershell

# Start PowerShell
pwsh
```

> **Note**
> If you get this error trying to install PowerShell:

```
powershell : Depends: libicu55 but it is not installable
```

Then you will need to run the following first (as a workaround):

```
sudo apt-get remove libicu57
wget http://security.ubuntu.com/ubuntu/pool/main/i/icu/libicu55_55.1-7ubuntu0.5_amd64.deb
sudo dpkg -i libicu55_55.1-7ubuntu0.5_amd64.deb
wget http://security.ubuntu.com/ubuntu/pool/main/o/openssl/libssl1.0.0_1.0.2g-1ubuntu4.18_amd64.deb
sudo dpkg -i libssl1.0.0_1.0.2g-1ubuntu4.18_amd64.deb
```

Then you will need to manually run "pwsh" to continue.

## Install on macOS
```
brew install powershell
```


Then you will need to manually run "pwsh" to continue.


# Building with PowerShell

## Install Dependencies

In order to install the necessary dependencies, a copy of the .NET Core 3.1 SDK (or newer, such as .NET 9 SDK), is required. Go to the following location and find the install page for your platform.

 * [.NET Core](https://docs.microsoft.com/en-us/dotnet/core/install/)

After installing .NET \[Core\] SDK, you may need to restart your terminal.

For the very first time you build, it's recommend to make sure you have all the dependencies installed. You can ensure this by running:

```PowerShell
./scripts/prepare-machine.ps1
```

Note at minimum CMake 3.20 on windows and 3.16 on other platforms is required. Instructions for installing the newest version on Ubuntu can be found here. https://apt.kitware.com/. The prepare-machine script will not do this for you.

### Additional Requirements on Windows

  * [CMake](https://cmake.org/) (The version installed with Visual Studio will likely not be new enough)
  * [Strawberry Perl](https://strawberryperl.com/) optional (required for OpenSSL build)
  * [Visual Studio 2019 or 2022](https://www.visualstudio.com/vs/) (or Build Tools for Visual Studio 2019/2022) with
    - C++ CMake tools for Windows
    - MSVC v142 - VS 2019 (or 2022) C++ (_Arch_) build tools
    - [Windows SDK](https://developer.microsoft.com/en-us/windows/downloads/windows-sdk) version 10.0.26100.0 or newer
  * Latest [Windows Insider](https://insider.windows.com/en-us/) builds (required for SChannel build)

## Running a Build

To build the code, you just need to run `build.ps1` in the `scripts` folder:

```PowerShell
./scripts/build.ps1
```

Note that `schannel` TLS provider requires the latest Windows versions (Windows Server 2022 or Insider Preview) to function. If you don't have `schannel` use `openssl` to build and test.

```
./scripts/build.ps1 -Tls openssl
```

The script has a lot of additional configuration options, but the default should be fine for most.

### Config options

`-Config <Debug/Release>` Allows for building in debug or release mode. **Debug** is the default configuration.

`-Arch <x86/x64/arm/arm64>` Selects the target architecture. On Linux, `build.ps1` defaults to the host architecture and supports `x64`, `arm`, and `arm64`, but not `x86`.

`-Static` Compiles msquic as a monolithic statically linkable library.
Supported only by Windows currently.

`-Tls <schannel/openssl>` Allows for building with different TLS providers. The default is platform dependent (Windows = schannel, Linux = openssl).

`-UseExternalOpenSSL` Links against an external/system OpenSSL (**3.5.0 or newer**) instead of building OpenSSL from the submodules. Only valid together with `-Tls openssl`. By default both `libssl` and `libcrypto` are dynamically linked from the system, so neither the `openssl` nor `quictls` submodule is required. If `-Static` is also specified, the external OpenSSL is linked statically instead (when the corresponding static libraries are available). If the system OpenSSL is older than 3.5.0 the build fails during CMake configuration with an "unsuitable version" error. When OpenSSL is installed outside the default system locations, add `-OpenSSLRootDir <path>` to point at it. For example, on a distro that ships OpenSSL 3.5+ (e.g. Ubuntu 26.04):

```PowerShell
./scripts/build.ps1 -Tls openssl -UseExternalOpenSSL
```

For finer-grained control (for example when the OpenSSL headers and libraries live in separate directories), invoke CMake directly with `-DQUIC_USE_EXTERNAL_OPENSSL=on` plus `-DQUIC_OPENSSL_INCLUDE_DIR=<path>` and `-DQUIC_OPENSSL_LIB_DIR=<path>`. The `build.ps1` helper intentionally exposes only the common `-OpenSSLRootDir` case.


`-Clean` Forces a clean build of everything.

For more info, take a look at the [build.ps1](../scripts/build.ps1) script.

## Build Output

By default the build output will go in the `build` folder and the final build binaries in the `artifacts` folder. Under that it will create per-platform folders with subfolders for architecture/tls combinations. This allows for building different platforms and configurations at the same time.

## Updating Clog Sidecar

Some code changes such as adding/updating new MsQuic traces require updating the CLOG sidecar for successful Linux builds. This is done by running the following command:
```PowerShell
./scripts/update-sidecar.ps1
```
This makes any necessary updates to the clog sidecar manifest and the generated files under `src/generated/` folder. The modified files must be committed along with the rest of the code changes for addressing the Linux build failures.

# Building with CMake

The following section details how to build MsQuic purely with CMake commands.

> **Please note** that since using CMake directly is not the recommended way of building MsQuic, it's likely that these instructions may fall out of date more often than the **Building with PowerShell** ones.

Note that you will need to disable logging if building with CMake exclusively. Logging enabled requires .NET Core and at least the configuration from prepare-machine.ps1 in order to build.

Note at minimum CMake 3.16 is required. Instructions for installing a the newest version on Ubuntu can be found here. https://apt.kitware.com/

## Install Dependencies

### Linux

The following are generally required. Actual installations may vary.

```
sudo apt-add-repository ppa:lttng/stable-2.13
sudo apt-get update
sudo apt-get install cmake
sudo apt-get install build-essential
sudo apt-get install liblttng-ust-dev
sudo apt-get install lttng-tools
```

On RHEL 8, you'll need to manually install CMake to get the latest version.
Download the x86_64 Linux installation script from cmake.org, and run the following
`sudo sh cmake.sh --prefix=/usr/local/ --exclude-subdir`
to install CMake.

RHEL 8 also requires the following:

```
sudo dnf install openssl-devel
sudo dnf install libatomic
```

### macOS
The build needs CMake and compiler.

```
brew install cmake
```
Minimally, build needs Xcode 'Command Line Tools`. That can be done via XCode in App Store or from command line
```
xcode-select --install
```

## Generating Build Files

### Windows

Ensure the corresponding "MSVC v142 - VS 2026 (or 2022) C++ (_Arch_) build tools" are installed for the target arch, e.g. selecting "Desktop development with C++" only includes x64/x86 but not ARM64 by default.
VS 2026
```
mkdir build && cd build
cmake -G 'Visual Studio 18 2026' -A x64 -DVCPKG_TARGET_TRIPLET=x64-windows-static ..
```

VS 2022
```
mkdir build && cd build
cmake -G 'Visual Studio 17 2022' -A x64 -DVCPKG_TARGET_TRIPLET=x64-windows-static ..
```

### Linux

```
mkdir build && cd build
cmake -G 'Unix Makefiles' ..
```

## Running a Build

```
cmake --build .
```

# Building for Rust

> **Rust support is currently experimental, and not officially supported.**

To build MsQuic for Rust, you still must install the dependencies listed above for the various platforms. Then simply run:

```cmd
cargo build
```

To run the tests:

```
cargo test
```

# Installing from vcpkg

You can download and install `MsQuic` using the [vcpkg](https://github.com/Microsoft/vcpkg) dependency manager:
```sh
git clone https://github.com/Microsoft/vcpkg.git
cd vcpkg
./bootstrap-vcpkg.sh #.\bootstrap-vcpkg.bat(for windows)
./vcpkg integrate install
./vcpkg install ms-quic
```
The `MsQuic` port in vcpkg is kept up to date by Microsoft team members and community contributors. If the version is out of date, please [create an issue or pull   request](https://github.com/Microsoft/vcpkg) on the vcpkg repository.

# Build Automation

MsQuic has several types and locations for build automation.

## GitHub

The most comprehensive build automation is on GitHub and run via GitHub Action workflows (see [here](https://github.com/microsoft/msquic/actions/workflows/build.yml)) on every PR and push to main. As of June 2025, over 200 different build configurations are run. These are meant to completely cover pretty much all build scenarios that are important to the project.

These builds don't produce any official, signed artifacts. They are merely used for validation and then test (execution) purposes.

## Internal

Microsoft then has official build pipelines that run internally (private) in secure build containers to produce the official binaries. These are then signed and eventually officially released. The main pipeline may be found [here](https://microsoft.visualstudio.com/undock/_build?definitionId=134439) (MSFT-only access required). This pipeline automatically picks up all main branch, release branch and tags from the public repo and mirrors them internally.

There is an older pipeline [here](https://mscodehub.visualstudio.com/msquic/_build?definitionId=1738), which has _mostly_ been superceded by the pipeline above. Issue [#4766](https://github.com/microsoft/msquic/issues/4766) tracks the work to completely move things over. For instance, Linux package publishing still only functions in this older pipeline.

## Linux build containers

The Dockerfiles under `.docker/` also serve `release/2.5` and `release/2.6`.
They use Ubuntu's CMake packages: all supported images meet these branches' Linux
minimum of CMake 3.16, without the Kitware repository. APT includes HTTPS support,
and `build-essential` supplies `make`. PowerShell uses the distribution's ICU
runtime; Ubuntu 24.04 does not need a separately downloaded `libicu72` package,
and Ubuntu 26.04 only needs the ICU runtime, not its development headers. Linux
OpenSSL builds use the GNU assembler rather than NASM.

The vcpkg tool checkout is pinned independently of each branch's package-registry
baseline. Keep its full Git history: resolving historical baselines and port trees
requires more than the pinned tool commit's shallow checkout.

Keep dependencies used beyond the default build: Ruby/FPM and RPM for packaging,
Clang/cppcheck/clang-tidy for analysis, GDB and LTTng for diagnostics, Perl for TLS
builds, and the ARM, XDP, NUMA and io_uring development packages for their respective
build configurations. Repository helpers and `sudo` are also used by preparation
scripts and the non-root developer container.

