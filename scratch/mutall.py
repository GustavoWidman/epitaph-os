# usage: mutall.py dry | FIRST LAST [ARCH]: marks all mutants in the tree, builds once and boots each. The command line says which one.
import subprocess,sys,os,time,re
def M(n): return f'(abi::MUT.load(core::sync::atomic::Ordering::Relaxed) == {off+n})'
def sub(p,a,b,nth=None):
    s=open(p).read()
    if nth is None:
        assert s.count(a)==1,(p,s.count(a),a); s=s.replace(a,b)
    else:
        i=-1
        for _ in range(nth+1): i=s.index(a,i+1)
        s=s[:i]+b+s[i+len(a):]
    open(p,'w').write(s)
K='crates/kernel/src/'
sub('crates/abi/src/lib.rs','pub mod aarch64;\n','pub static MUT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);\npub mod aarch64;\n')
sub(K+'lib.rs','    log::init();\n    firmware::init(boot_info);','    if let Some(n) = cmdline::value("mut").and_then(|n| n.parse().ok()) { abi::MUT.store(n, core::sync::atomic::Ordering::Relaxed); }\n    log::init();\n    firmware::init(boot_info);')
sub('crates/xtask/src/image/layout.rs','    let entry = entry_config(target, Some(options))?;','    let options = std::env::var("MUT").map_or(options.to_string(), |n| format!("mut={n} {options}"));\n    let entry = entry_config(target, Some(&options))?;')
H=os.path.dirname(os.path.abspath(__file__))
last={}
for off,name in [m for m in ((100,'mut4b.py'),(200,'mut4c2.py'),(300,'mut4d.py'),(400,'mut4e2.py'),(500,'mut4f.py'),(600,'mut4g.py'),(700,'mut4h.py'),(800,'mut5a.py')) if m[0]==int(sys.argv[2])//100*100 or int(sys.argv[2])==499]:
    src=open(f'{H}/{name}').read()
    src=re.split(r"^if sys\.argv\[1\]=='dry'|^def run",src,flags=re.M)[0]
    # Without its own marks and its own way to replace.
    src=re.sub(r"^M=.*$",'',src,flags=re.M); src=re.sub(r"^def sub.*\n(?:    .*\n|        .*\n)+",'',src,flags=re.M)
    exec(src)
if sys.argv[1]=='dry': sys.exit()
arch=sys.argv[3] if len(sys.argv)>3 else 'x86_64'
def run(n,tests,limit):
    env=dict(os.environ); env.pop('MUT',None)
    if n: env['MUT']=str(n)
    t=time.time()
    try: p=subprocess.run(['cargo','xtask','test',*tests,'--arch',arch,'--kernel','epitaph'],capture_output=True,text=True,errors='replace',timeout=limit,env=env)
    except subprocess.TimeoutExpired: return 'timeout',time.time()-t,[]
    o=p.stdout+p.stderr
    f=[l[:230] for l in o.splitlines() if l.startswith('FAIL')]
    if p.returncode and not f: print(o[-3000:],flush=True); sys.exit('does not build')
    return ('caught' if p.returncode else 'PASSES'),time.time()-t,f
S=['ktest'],['kexec::opened'],['kexec::mounts','user::handover_survey']
if int(sys.argv[1])>=500: S=['ktest'],['kexec::volume'],['kexec::mounts','user::handover_survey']
if int(sys.argv[1])>=700: S=['ktest','user::kmsg'],['kexec::opened'],['kexec::mounts']
if int(sys.argv[1])>=800: S=['kexec::groups'],['kexec::sockets','kexec::pidfds']
if len(sys.argv)<=4:
    w,t,f=run(0,sum(S,[]),6000); print('MUT 0',w,round(t),*f[:3],sep=' | ',flush=True)
    if w!='PASSES': sys.exit('the baseline fails')
ALL=[*range(101,123),*range(201,218),*range(301,311),*range(402,410),*range(501,520),*range(601,618),*range(701,715),*range(801,823)]
for n in ALL:
    if not int(sys.argv[1])<=n<=int(sys.argv[2]): continue
    if os.environ.get('ONLY') and str(n) not in os.environ['ONLY'].split(','): continue
    all_t=0
    for tests in S:
        w,t,f=run(n,tests,900); all_t+=t
        if w!='PASSES': break
    print('MUT',n,w,round(all_t),*f[:2],sep=' | ',flush=True)
