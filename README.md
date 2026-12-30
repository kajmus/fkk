# links and resources

## inspiration

### watch mode
two submodes looking at the current open files like lsof and second by bpf monitoring opening and closing files

    lsof

## commands

for generating vmllinux.h file

    bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

searching for entrypoints and functions

    sudo bpftrace -lv 'fentry:*security_file*'


### versioned linux source code
    https://elixir.bootlin.com


# debug

cjson has problems... on debian to install 
    
    sudo apt install libcjson-dev

or fedora

    sudo dnf install cjson-devel

# temp ideas

# web server test
create web server in cgroup (less variables for forking and shit)


## counting drops
- counting drops in bpf once and if user space is not keeping up we need a way to filer them for performance since i think its more likealy they will be skipped in user space like saving to file or printing but i don't knwo how much


## other todo
- add timestamps to watch
- add check if the program can even run (bpf is setup)
- add watch modes file output

- cleanup refactor
- doxygen 
- drop counter initialization check

- add file output 


- pids can be extended to look at parrent id not necesserly a map of given pids
- (monitor) add auid filtering
- (guard) pid should be skipped or overlookd mostly
- (guard) uid can be policy helpers not a faundation- fauntation for guard should be cgorup
- (guard) extend cgroup to struct containing id, policies, flags. this is for cases where w e look at the subtree or singular cgorup

- json (monitor) in cli input path of file to save to, (guard) just a switch that saves the data to system logs