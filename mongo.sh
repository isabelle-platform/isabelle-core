#!/bin/bash
# The database of a development stand or of a test run.
#
#   ./mongo.sh <name>            in a Docker container, mongo-<name>
#   ./mongo.sh <name> --native   as a process of this machine, without Docker
#
# Either way it listens on port 27017 and keeps its data in ../<name>-data,
# and starting it replaces the one already running for the same name.
#
# --native takes mongod and mongosh from PATH. Where one is missing on Linux,
# it is downloaded into MONGO_HOME (~/.cache/isabelle-mongo) and, as root,
# linked into /usr/local/bin. This is the mode for a place that has no Docker
# of its own, such as the container a test suite runs in.

MONGO_VERSION="${MONGO_VERSION:-8.2.12}"
MONGOSH_VERSION="2.14.4"

name="$1"
mode="$2"

function fail() {
    echo "mongo.sh: $*" >&2
    exit 1
}

function info() {
    echo "mongo.sh: $*"
}

if [ "${name}" == "" ] ; then
    echo No database >&2
    exit 1
fi
case "${name}" in
    -*|*/*) fail "not a database name: ${name}" ;;
esac
case "${mode}" in
    ""|--native) ;;
    *) fail "unknown argument: ${mode}" ;;
esac

data="$(realpath ..)/${name}-data"
pidfile="${data}.pid"
logfile="${data}.log"

# Both modes stop both kinds first: two servers on one data directory would
# ruin it.
function stop_container() {
    command -v docker > /dev/null 2>&1 || return 0
    # Only this stand's own container, by its exact name. Matching "mongo"
    # anywhere in `docker ps` also caught other stands' databases on the same
    # machine, and would have stopped and deleted them.
    docker rm -f "mongo-${name}" > /dev/null 2>&1 || true
}

# Whether PID $1 is a mongod on this data directory. The number may belong to
# another process by now, or to one that ended and was never waited for, as in
# a container whose first process does not do that: `kill -0` accepts both.
function is_ours() {
    ps -p "$1" -o args= 2>/dev/null | grep -qF -- "--dbpath ${data} "
}

function stop_native() {
    local pid

    [ -s "${pidfile}" ] || return 0
    pid="$(cat "${pidfile}")"
    is_ours "${pid}" || return 0

    info "stopping PID ${pid}"
    kill "${pid}"
    for _ in $(seq 1 60) ; do
        is_ours "${pid}" || return 0
        sleep 0.5
    done
    fail "PID ${pid} does not stop"
}

function port_is_open() {
    (exec 3<>"/dev/tcp/127.0.0.1/27017") 2>/dev/null
}

# Unpack the archive at $1, whose SHA-256 is $2, into $3. It is kept beside
# it, and downloaded only when it is not there whole.
function fetch() {
    local archive="$3.tgz"

    mkdir -p "$3" || return 1
    if ! echo "$2  ${archive}" | sha256sum -c - > /dev/null 2>&1 ; then
        info "downloading $1"
        curl -fsSL --retry 3 -o "${archive}" "$1" || return 1
        echo "$2  ${archive}" | sha256sum -c - > /dev/null || return 1
    fi
    tar -xzf "${archive}" -C "$3" --strip-components=1
}

# Have mongod and mongosh on PATH.
function find_binaries() {
    local home="${MONGO_HOME:-${HOME}/.cache/isabelle-mongo}"
    local server="${home}/mongodb-${MONGO_VERSION}"
    local shell="${home}/mongosh-${MONGOSH_VERSION}"
    local arch shell_arch shell_sum url sum tool

    export PATH="${PATH}:${server}/bin:${shell}/bin"
    if command -v mongod > /dev/null && command -v mongosh > /dev/null ; then
        return 0
    fi

    [ "$(uname -s)" == "Linux" ] || fail "install mongod and mongosh first"
    case "$(uname -m)" in
        x86_64)
            arch="x86_64"
            shell_arch="x64"
            shell_sum="1af802ab2bc0230487001d1920fd7ef36bce7088812958e24e84d2b42e36c81d"
            ;;
        aarch64|arm64)
            arch="aarch64"
            shell_arch="arm64"
            shell_sum="1709414191eee59c0066f8b343db25bc342978ba5bff141ce2d77f3d8e0a49bb"
            ;;
        *) fail "no MongoDB build for $(uname -m)" ;;
    esac

    if ! command -v mongod > /dev/null ; then
        url="https://fastdl.mongodb.org/linux/mongodb-linux-${arch}-ubuntu2404-${MONGO_VERSION}.tgz"
        sum="$(curl -fsSL --retry 3 "${url}.sha256" | cut -d' ' -f1)"
        [ "${sum}" != "" ] || fail "no checksum for ${url}"
        fetch "${url}" "${sum}" "${server}" || fail "could not download mongod"
    fi
    if ! command -v mongosh > /dev/null ; then
        url="https://downloads.mongodb.com/compass/mongosh-${MONGOSH_VERSION}-linux-${shell_arch}.tgz"
        fetch "${url}" "${shell_sum}" "${shell}" || fail "could not download mongosh"
    fi

    # For the scripts that run after this one and look for them on PATH.
    if [ "$(id -u)" == "0" ] ; then
        for tool in "${server}/bin/mongod" "${shell}/bin/mongosh" ; do
            [ -x "${tool}" ] && ln -sf "${tool}" /usr/local/bin/
        done
    fi
    mongod --version > /dev/null || fail "mongod does not run on this system"
}

function start_native() {
    local pid

    find_binaries
    port_is_open && fail "port 27017 is taken by another server"
    mkdir -p "${data}" || fail "cannot create ${data}"

    # Loopback only: there is no password on it.
    nohup mongod --dbpath "${data}" --bind_ip 127.0.0.1 --port 27017 \
        > "${logfile}" 2>&1 < /dev/null &
    pid=$!
    echo "${pid}" > "${pidfile}"

    for _ in $(seq 1 120) ; do
        if ! kill -0 "${pid}" 2>/dev/null ; then
            tail -n 20 "${logfile}" >&2
            fail "mongod exited, log in ${logfile}"
        fi
        if port_is_open ; then
            info "PID ${pid}, data in ${data}, log in ${logfile}"
            return 0
        fi
        sleep 0.5
    done
    fail "mongod does not answer on port 27017, log in ${logfile}"
}

stop_container
stop_native

if [ "${mode}" == "--native" ] ; then
    start_native
    exit 0
fi

# 8.2, not 8.0: mongod 8.0 refuses to start on a Linux kernel of 6.19 or
# newer (SERVER-121912), and that is what Docker Desktop's VM runs now. 8.2
# opens data written by 8.0 and leaves its compatibility version at 8.0, so a
# stand can still go back. MONGO_IMAGE picks another one.
#
# mongod runs as root, straight from the entrypoint. The image's own start-up
# drops to its `mongodb` user, which owns the files only while Docker Desktop
# maps ownership for it; once it stops doing that (it did, after a restart)
# every data file is root's with mode 600 and mongod dies with "Operation
# not permitted" on WiredTiger.wt. This is a development database on the
# developer's own disk: root in its own container is not a concern there.
docker run -p 27017:27017 \
           --name "mongo-${name}" \
           -v "${data}:/data/db" \
           --user 0:0 --entrypoint mongod \
           -d "${MONGO_IMAGE:-mongo:8.2}" --bind_ip_all --dbpath /data/db
