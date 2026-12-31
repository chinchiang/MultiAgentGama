"""注入隔離 Node.js 容器內執行的重播工作程序原始碼。
Embedded Node.js worker script executed inside isolated replay containers."""

_NODE = """
const emitResults = process.stdout.write.bind(process.stdout);
const urlPrototype = require('node:url').URL.prototype;
const readHostname = Function.call.bind(Object.getOwnPropertyDescriptor(urlPrototype, 'hostname').get);
process.stdout.write = process.stderr.write.bind(process.stderr);
const fs = require('node:fs');
const {registerHooks} = require('node:module');
const aliases = JSON.parse(fs.readFileSync('/trial/workspace.json', 'utf8'));
const registrations = new Map();
const cases = JSON.parse(fs.readFileSync('/trial/inputs.json', 'utf8'));
const compiler = '/node_modules/typescript/lib/typescript.js';
const versions = cases[0].versions;
const commonjs = new Set(cases[0].commonjs);
if (commonjs.size && fs.existsSync(compiler)) require.extensions['.ts'] = require.extensions['.js'];
const bundles = new Map();
const revision = cases[0].revision;
const plan = '/opt/replay-bundle/'+revision+'.json';
const entries = /^[0-9a-f]{40}$/.test(revision) && fs.existsSync(plan) ? JSON.parse(fs.readFileSync(plan,'utf8')) : [];
if (!Array.isArray(entries) || entries.length > 32 || entries.some(e => typeof e !== 'string' ||
    !e.endsWith('.ts') || e.includes('..') || !/^[a-zA-Z0-9_./@+-]+$/.test(e))) throw Error();
async function providerContext(c, read) {
    const {RateLimitRegistry} = await import('/trial/src/scheduler/rateLimitRegistry.ts');
    const {wrapProviderWithRateLimiting} = await import('/trial/src/scheduler/providerWrapper.ts');
    const registry = new RateLimitRegistry({maxConcurrency:1});
    const controller = new AbortController();
    const failure = new Error('unrelated network timeout');
    let value, calls = 0;
    const provider = {
        id: () => 'throwing', config:{maxRetries:c.fixture.provider_retries},
        async callApi() {
            calls++;
            value = read();
            controller.abort('cancelled');
            throw failure;
        }
    };
    try {
        await wrapProviderWithRateLimiting(provider, registry).callApi('fixture', undefined, {abortSignal:controller.signal});
    } catch (err) {
        if (err === failure && calls === 1) return value;
        throw err;
    } finally {
        registry.dispose();
    }
    throw Error();
}
function coverageCommands(c, cleanup) {
    const ts = require(compiler);
    const directories = new Map();
    for (const file of c.inventory) {
        let dir = '/trial';
        const parts = file.split('/');
        for (const [i, name] of parts.entries()) {
            if (!directories.has(dir)) directories.set(dir, {files:[], directories:new Set()});
            const node = directories.get(dir);
            if (i === parts.length-1) node.files.push(name);
            else node.directories.add(name);
            dir += '/' + name;
        }
    }
    const config = ts.parseJsonConfigFileContent(c.config, {
        useCaseSensitiveFileNames:true, fileExists:() => false, readFile:() => undefined,
        readDirectory:(path, ext, exclude, include, depth) =>
            ts.matchFiles(path,ext,exclude,include,true,'/trial',depth,dir => {
                const data = directories.get(dir);
                return data ? {files:data.files,directories:[...data.directories]} : {files:[],directories:[]};
            }, p => p),
    }, '/trial');
    if (config.errors.length || !config.fileNames.length || config.fileNames.some(p => !p.startsWith('/trial/'))) throw Error();
    const child = require('node:child_process');
    const original = child.execFileSync;
    const sync = require('node:module').syncBuiltinESMExports;
    let listed = 0, compiled = 0;
    cleanup.push(() => { child.execFileSync = original; sync(); });
    child.execFileSync = (cmd, args, opts) => {
        if (opts?.cwd !== '/trial' || opts.encoding !== 'utf8') throw Error();
        if (cmd === 'git' && JSON.stringify(args) === '["ls-files"]' && ++listed === 1)
            return c.inventory.join('\\n') + '\\n';
        if (cmd === process.execPath && JSON.stringify(args) === '["/node_modules/typescript/bin/tsc","--showConfig"]'
            && ++compiled === 1) return JSON.stringify({files:config.fileNames.map(p => '.'+p.slice(6))});
        throw Error();
    };
    sync();
    return () => listed === 1 && compiled === 1;
}
async function bundleTypescript(source) {
    const entry = '/trial/'+source;
    if (bundles.has(entry)) return bundles.get(entry);
    const alias = cases[0].fixture.environment_profile === 'tsconfig_tilde' ? {'~':'/trial/src'} :
        cases[0].fixture.environment_profile === 'tsconfig_src' ? {'@':'/trial/src'} :
        cases[0].fixture.environment_profile === 'tsconfig_root' ? {'@':'/trial'} : {};
    if (cases[0].fixture.store_writes) alias.store2 = '/trial/src/store2.ts';
    for (const [folder, entries] of Object.entries(aliases)) {
        if (!source.startsWith(folder)) continue;
        for (const [name, [prefix, main]] of Object.entries(entries)) {
            if (!/^@[a-z0-9_-]+[/][a-z0-9_-]+$/i.test(name) || !prefix || name in alias) continue;
            const path = '/trial/'+prefix+main;
            if (fs.statSync(path,{throwIfNoEntry:false})?.isFile()) alias[name] = path;
        }
    }
    const old = process.env.GOMAXPROCS;
    try {
        process.env.GOMAXPROCS = '1';
        const esbuild = require('/node_modules/esbuild');
        const result = await esbuild.build({
            plugins:[{name:'source-url',setup(build) {
                build.onLoad({filter:/^[/]trial[/].*[.]ts$/}, async ({path})=>{
                    const text = fs.readFileSync(path,'utf8');
                    if (!text.includes('import.meta.url')) return;
                    const url = require('node:url').pathToFileURL(path).href;
                    const result = await esbuild.transform(text,{loader:'ts',target:'node22',sourcefile:path,
                        define:{'import.meta.url':JSON.stringify(url)}});
                    return {contents:result.code,loader:'js',resolveDir:require('node:path').dirname(path)};
                });
            }}],
            define:cases[0].fixture.store_writes ?
                {__STORE2_VERSION__:JSON.stringify(cases[0].fixture.store_version)} : {},
            entryPoints:[entry], write:false, bundle:true, packages:'external', platform:'node',
            format:'cjs', alias, logLevel:'silent', target:'node22', tsconfigRaw:{},
        });
        if (result.outputFiles.length !== 1 || result.outputFiles[0].contents.length > 8388608) throw Error();
        const Module = require('node:module');
        const mod = new Module(entry);
        mod.paths = ['/node_modules'];
        mod._compile(result.outputFiles[0].text, entry);
        bundles.set(entry,mod.exports);
        return mod.exports;
    } finally {
        if (old === undefined) delete process.env.GOMAXPROCS;
        else process.env.GOMAXPROCS = old;
    }
}
function useCommonJS(url) {
    if (!commonjs.size || !url.startsWith('file:///trial/') || !url.endsWith('.ts') || !fs.existsSync(compiler))
        return false;
    let dir = new URL('./', url);
    while (dir.href.startsWith('file:///trial/')) {
        if (commonjs.has(dir.href.slice('file:///trial/'.length))) return true;
        if (fs.existsSync(new URL('package.json', dir))) break;
        dir = new URL('../', dir);
    }
    return false;
}
function versionPrefix(url) {
    if (!url.startsWith('file:///trial/') || !url.split('?')[0].endsWith('.ts')) return '';
    if (cases[0].fixture.vite_mount && url.startsWith('file:///trial/src/app/'))
        return 'import.meta.env = '+JSON.stringify({VITE_PUBLIC_BASENAME:cases[0].fixture.vite_mount})+';';
    let dir = new URL('./', url);
    while (dir.href.startsWith('file:///trial/')) {
        const key = dir.href.slice('file:///trial/'.length);
        if (Object.hasOwn(versions, key)) return 'import.meta.env = '+JSON.stringify(versions[key])+';'+String.fromCharCode(10);
        if (fs.existsSync(new URL('package.json', dir))) break;
        dir = new URL('../', dir);
    }
    return '';
}
function packageMocks(profile, override) {
    const name = '@azure/storage-blob';
    const path = 'sdk/storage/storage-blob';
    const manifest = '/repo/'+path+'/package.json';
    const version = profile === 'package-new' ? '2.0.0' : '1.2.3';
    const tag = 'refs/tags/'+name+'_1.2.3';
    const queue = [];
    const push = (args,output) => queue.push([args,output]);
    if (profile.startsWith('package-')) {
        const exists = fs.existsSync, read = fs.readFileSync;
        push(['exists'],profile !== 'package-missing');
        if (profile !== 'package-missing') push(['read'],JSON.stringify({name,version}));
        override(fs,'existsSync',file=>file===manifest ? take(['exists']) : exists(file));
        override(fs,'readFileSync',(file,...rest)=>file===manifest ? take(['read']) : read(file,...rest));
    }
    if (!profile.startsWith('tag-') && profile !== 'package-missing') {
        const output = {'npm-other':'1.2.2\\n','npm-empty':'','package-new':null};
        push(['pnpm','/repo','view',name+'@'+version,'version'],Object.hasOwn(output,profile)?output[profile]:'1.2.3\\n');
    }
    if (profile.startsWith('tag-') || (profile.startsWith('package-') && !['package-new','package-missing'].includes(profile))) {
        let stdout = (profile.startsWith('tag-')?'abc123def456':'abc123')+'\\t'+tag+'\\n';
        if (profile === 'tag-peeled') stdout += 'def456abc123\\t'+tag+'^{}\\n';
        if (profile === 'package-untagged') stdout = '';
        push(['git','/repo','ls-remote','https://github.com/Azure/azure-sdk-for-js.git','--tags',tag+'*'],
            {status:0,stdout,stderr:''});
        if (profile.startsWith('package-') && stdout) {
            push(['git','/repo','cat-file','-e','abc123'],{status:0,stdout:'',stderr:''});
            const files = profile === 'package-docs' ?
                ['README.md','test/unit.spec.ts','samples-dev/demo.ts','samples/example.js','CHANGELOG.md'] :
                profile === 'package-source' ? ['src/index.ts'] : [];
            push(['git','/repo','diff','--name-only','abc123','--',path],
                {status:0,stdout:files.map(file=>path+'/'+file).join('\\n')+'\\n',stderr:''});
        }
    }
    let invalid = false;
    function take(args) {
        if (JSON.stringify(queue[0]?.[0]) !== JSON.stringify(args)) {
            invalid = true;
            throw Error();
        }
        const result = queue.shift()[1];
        if (result === null) throw Error('E404');
        return result;
    }
    return {take,verify:()=>!invalid && queue.length===0};
}
const blockedBun = 'file:///trial/.blocked-bun.mjs';
if (registerHooks) registerHooks({
    load(url, context, next) {
        if (cases[0].fixture.agy_markdown && url === 'file:///trial/commands/agy.md')
            return {format:'module',shortCircuit:true,source:'export default '+JSON.stringify(fs.readFileSync(new URL(url),'utf8'))};
        if (cases[0].fixture.block_bun_spawn && url === blockedBun)
            return {format:'module',shortCircuit:true,source:'export let attempted=false; export function spawn(){attempted=true;throw Error();}'};
        const profile = cases[0].fixture.profile;
        if (cases[0].fixture.azure) {
            const root = 'file:///trial/eng/tools/ci-runner/src/';
            if (url === root+'env.js') return {format:'module',shortCircuit:true,source:
                "export const getBaseDir = () => '/repo';"};
            if (url === root+'spawn.js') return {format:'module',shortCircuit:true,source:
                "let take; export function bind(fn){take=fn;} export const spawnPnpmWithOutput=(...a)=>take(['pnpm',...a]);"+
                "export const spawnGitWithOutput=(...a)=>take(['git',...a]);"};
        }
        if (profile?.startsWith('broker-') && url === 'file:///trial/extensions/msal-node-extensions/src/broker/NativeBrokerPlugin.ts') {
            const ts = require(compiler);
            const tree = ts.createSourceFile(url,fs.readFileSync(new URL(url),'utf8'),ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
            const classes = tree.statements.filter(n=>ts.isClassDeclaration(n) && n.name?.text === 'NativeBrokerPlugin');
            if (tree.parseDiagnostics.length || classes.length !== 1) throw Error();
            const constructors = classes[0].members.filter(ts.isConstructorDeclaration);
            if (constructors.length !== 1) throw Error();
            const error = profile === 'broker-start' ? undefined : {errorCode:0,errorStatus:0,errorContext:'Test Startup Error',errorTag:0};
            const source = 'const msalNodeRuntime='+JSON.stringify({StartupError:error})+
                '; class Logger {} const name="local",version="0"; export class NativeBrokerPlugin {'+
                constructors[0].getText(tree)+'}';
            const result = ts.transpileModule(source,{reportDiagnostics:true,compilerOptions:{
                target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}});
            if (result.diagnostics.length) throw Error();
            return {format:'module',source:result.outputText,shortCircuit:true};
        }
        const author = profile === 'author-route';
        const route = (author || profile === 'email-route') &&
            url === 'file:///trial/src/server/routes/'+(author ? 'eval' : 'user')+'.ts';
        const tracing = ['trace-run','trace-abort','trace-failure'].includes(profile) &&
            url === 'file:///trial/src/evaluator/engine.ts';
        if (route || tracing) {
            const ts = require(compiler);
            const tree = ts.createSourceFile(url,fs.readFileSync(new URL(url),'utf8'),ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
            if (tree.parseDiagnostics.length) throw Error();
            let source;
            if (route) {
                const handlers = tree.statements.filter(ts.isExpressionStatement).map(s => s.expression)
                    .filter(e => ts.isCallExpression(e) && e.expression.getText(tree) === (author?'evalRouter.patch':'userRouter.post')
                        && e.arguments.length === 2 && e.arguments[0].text === (author?'/:id/author':'/email'));
                if (handlers.length !== 1 || !ts.isArrowFunction(handlers[0].arguments[1])) throw Error();
                source = 'export function bind({Eval,EvalSchemas,UserSchemas,getUserEmail,setUserEmail,z,replyValidationError}){return ('+
                    handlers[0].arguments[1].getText(tree)+');}';
            } else {
                const classes = tree.statements.filter(n => ts.isClassDeclaration(n) && n.name?.text === 'Evaluator');
                if (classes.length !== 1) throw Error();
                const methods = ['acquireOtlpReceiver','evaluateWithResources'].map(name => {
                    const found = classes[0].members.filter(n => ts.isMethodDeclaration(n) && n.name.getText(tree) === name);
                    if (found.length !== 1) throw Error();
                    return found[0].getText(tree);
                });
                source = 'export function bind({initializeOtel,shutdownOtel,flushOtel,getDefaultOtelConfig,logger,cliState,'+
                    'startOtlpReceiverIfNeeded,stopOtlpReceiverIfNeeded,isOtlpReceiverStarted,isTracingEnabledForSuite,'+
                    'redteamProviderManager}){return new class {'+methods.join(' ')+'};}';
            }
            const result = ts.transpileModule(source,{reportDiagnostics:true,compilerOptions:{
                target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}});
            if (result.diagnostics.length) throw Error();
            return {format:'module',source:result.outputText,shortCircuit:true};
        }
        if (url.startsWith('file:///trial/packages/api-reference/src/features/operation-actions/icons/') && url.endsWith('.vue')) {
            const raw = fs.readFileSync(new URL(url),'utf8');
            const template = raw.split('<template>')[1].split('</template>')[0].trim();
            return {format:'module', shortCircuit:true, source:'export default {template:'+JSON.stringify(template)+'};'};
        }
        if (url.startsWith('file:///trial/') && url.endsWith('/package.json?metadata')) {
            const raw = fs.readFileSync(new URL(url), 'utf8');
            const data = JSON.parse(raw);
            if (typeof data.version !== 'string') throw Error();
            return {format:'module', shortCircuit:true, source:
                'const pkg = JSON.parse('+JSON.stringify(raw)+'); export default pkg; export const version=pkg.version;'};
        }
        if (cases[0].fixture.spawn_module && url === 'file:///trial/' + cases[0].fixture.spawn_module) {
            return {format:'module', shortCircuit:true, source:`
                export let calls = 0;
                let fixture;
                export function reset(value) { fixture = value; calls = 0; }
                function unexpected() { calls += 2; throw Error(); }
                export function spawnPnpm() {
                    if (fixture.spawn_status === undefined || ++calls !== 1) unexpected();
                    return fixture.spawn_status;
                }
                export function spawnPnpmWithOutput() {
                    if (!fixture.spawn_error || ++calls !== 1) unexpected();
                    throw Error(fixture.spawn_error);
                }
                export {unexpected as spawnPnpmRun, unexpected as spawnGitWithOutput};
            `};
        }
        if (url.startsWith('file:///trial/') && url.endsWith('.js') && fs.statSync(new URL(url)).size <= 256000) {
            const raw = fs.readFileSync(new URL(url), 'utf8');
            const json = /^const ([a-zA-Z_$][a-zA-Z0-9_$]*) = require[(](['"][.][/]([a-zA-Z0-9_-]+)[.]json['"])[)];?$/;
            if (json.test(raw.split(String.fromCharCode(10),1)[0]) && /^export function /m.test(raw)) {
                const source = raw.replace(new RegExp(json.source,'m'),"import $1 from $2 with { type: 'json' };");
                return {format:'module',shortCircuit:true,source};
            }
        }
        const style = url.split('?')[0] === 'file:///trial/packages/@react-spectrum/s2/style/style-macro.ts';
        const code = raw => url.split('?')[0] === 'file:///trial/packages/@react-spectrum/s2/style/tokens.ts'
            ? raw.replace(/^import [*] as originalTokens from '(?:[.]|@adobe[/]spectrum-tokens[/]dist[/]json)[/]variables[.]json';$/m,
                          line => line.replace('* as originalTokens', 'originalTokens')) : raw;
        const prefix = style && !useCommonJS(url) ? 'const __dirname = import.meta.dirname;' : versionPrefix(url);
        const cjs = useCommonJS(url);
        if (!cjs && (!url.startsWith('file:///trial/') || !url.endsWith('.ts?compile'))) {
            const result = next(url, context);
            if (result.source && url.endsWith('/style/tokens.ts')) return {...result, source:code(result.source.toString())};
            if (!prefix || !result.source || (!style && !result.source.toString().includes('import.meta.env'))) return result;
            return {...result, source:prefix+result.source.toString()};
        }
        const ts = require(compiler);
        const {outputText, diagnostics} = ts.transpileModule(code(fs.readFileSync(new URL(url), 'utf8')), {
            reportDiagnostics: true,
            compilerOptions: {target: ts.ScriptTarget.ES2022, module: cjs ? ts.ModuleKind.CommonJS : ts.ModuleKind.ESNext,
                              ...(cjs ? {esModuleInterop:true} : {})}
        });
        if (diagnostics.some(d => d.category === ts.DiagnosticCategory.Error)) throw Error();
        return {format:cjs ? 'commonjs' : 'module', source:prefix+outputText, shortCircuit:true};
    },
    resolve(spec, context, nextResolve) {
        if (cases[0].fixture.block_bun_spawn && (spec === blockedBun ||
            (spec === 'bun' && context.parentURL === 'file:///trial/src/agy-runner.ts')))
            return {url:blockedBun,shortCircuit:true};
        if (spec === 'pdfjs-lib' && cases[0].fixture.shared_util &&
            ['file:///trial/web/pdf_history.js','file:///trial/web/event_utils.js'].includes(context.parentURL))
            return nextResolve('file:///trial/src/shared/util.js', context);
        const registration = registrations.get(context.parentURL);
        if (registration && registration.name === spec)
            return nextResolve(registration.source, context);
        const next = (path, ctx) => {
            const result = nextResolve(path, ctx);
            if ((context.parentURL?.endsWith('.ts?compile') || ['other-config','test-id'].includes(cases[0].fixture.profile)) && result.url.startsWith('file:///trial/') &&
                result.url.endsWith('.ts')) return {...result, url:result.url+'?compile'};
            if (!Array.from(context.conditions).includes('require') &&
                result.url.startsWith('file:///trial/') && result.url.endsWith('/package.json')
                && context.parentURL?.split('?')[0].endsWith('.ts') && (!context.importAttributes?.type || context.importAttributes.type === 'json'))
                return typeof JSON.parse(fs.readFileSync(new URL(result.url), 'utf8'))?.version === 'string'
                    ? {...result, url:result.url+'?metadata', importAttributes:{}} : {...result, importAttributes:{type:'json'}};
            if ((result.url.startsWith('file:///trial/') ||
                 (result.url.startsWith('file:///node_modules/@adobe/spectrum-tokens/') &&
                  context.parentURL?.startsWith('file:///trial/packages/@react-spectrum/s2/style/'))) && result.url.endsWith('.json') &&
                context.parentURL?.split('?')[0].endsWith('.ts') && !context.importAttributes?.type)
                return {...result, importAttributes:{type:'json'}};
            return result;
        };
        try { return next(spec, context); }
        catch (err) {
            if (['ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_PACKAGE_PATH_NOT_EXPORTED'].includes(err.code)
                && context.parentURL?.startsWith('file:///trial/') && !spec.startsWith('.')
                && !spec.includes('..') && /^(?:[$]lib[/])?[@a-zA-Z0-9_./-]+$/.test(spec)) {
                const from = Object.keys(aliases).sort((a,b) => b.length-a.length).find(p => context.parentURL.startsWith('file:///trial/'+p));
                const name = from && Object.keys(aliases[from]).find(n => spec === n || spec.startsWith(n+'/'));
                if (name) {
                    const [prefix, main] = aliases[from][name];
                    const suffix = spec.slice(name.length+1).replace(/^lib[/]/,'');
                    if (name === '@' && prefix === 'packages/api-reference/' &&
                        /^features[/]operation-actions[/]icons[/][A-Za-z]+Icon[.]vue$/.test(suffix))
                        return next('/trial/'+prefix+'src/'+suffix, context);
                    const options = suffix ? ['src/'+suffix+'.ts','src/index-'+suffix+'.ts','src/'+suffix+'/index.ts','src/submodules/'+suffix+'/index.ts']
                        : [main];
                    const paths = prefix === 'src/' && suffix ? options.map(p => p.slice(4)) : options;
                    const files = paths.map(p => '/trial/'+prefix+p).filter(p => fs.statSync(p, {throwIfNoEntry:false})?.isFile());
                    if (files.length === 1) return next(files[0], context);
                }
            }
            if (!['ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_UNSUPPORTED_DIR_IMPORT'].includes(err.code) ||
                !(spec === '.' || spec === '..' || spec.startsWith('./') || spec.startsWith('../')) ||
                !context.parentURL?.startsWith('file:///trial/')) throw err;
            const parent = context.parentURL.split('?')[0];
            const ts = parent.endsWith('.ts');
            if (!ts && (!parent.endsWith('.js') || spec.split('/').at(-1).includes('.'))) throw err;
            const base = new URL(spec, context.parentURL);
            if (cases[0].fixture.sdk_internal && base.href.startsWith('file:///trial/packages/aws-sdk/src/internal/'))
                base.pathname = base.pathname.replace('/trial/packages/aws-sdk/src/internal/', '/trial/src/internal/');
            if (!base.href.startsWith('file:///trial/') || base.search || base.hash) throw err;
            const ext = ts ? '.ts' : '.js';
            const options = ts && spec.endsWith('.js') ? [base.href.slice(0,-3)+'.ts'] :
                [base.href+ext, base.href.replace(/[/]$/, '')+'/index'+ext];
            if (['other-config','test-id'].includes(cases[0].fixture.profile))
                options.push(base.href+(ts ? '.js' : '.ts'));
            const found = options.filter(u => fs.statSync(new URL(u), {throwIfNoEntry:false})?.isFile());
            if (found.length === 2 && ts && cases[0].fixture.sdk_bundler && base.href.startsWith('file:///trial/src/'))
                return next(found[0], context);
            if (found.length !== 1) throw err;
            return next(useCommonJS(parent) ? new URL(found[0]).pathname : found[0], context);
        }
    }
});
function valid(x, depth=0, structuralMap=false) {
    if (depth > 5) return false;
    if (x === null || typeof x === 'boolean' || Number.isSafeInteger(x) || typeof x === 'string') return true;
    if (typeof x !== 'object' || 'toJSON' in x) return false;
    if (Array.isArray(x)) {
        return x.length <= 32 && Object.keys(x).length === x.length &&
            Array.from(x).every(v => valid(v, depth+1, structuralMap));
    }
    const proto = Object.getPrototypeOf(x);
    return (proto === Object.prototype || (structuralMap && proto === null)) && Reflect.ownKeys(x).length <= 32 &&
        Reflect.ownKeys(x).every(k => typeof k === 'string' && Object.hasOwn(x,k) &&
            Object.getOwnPropertyDescriptor(x,k).enumerable && valid(x[k], depth+1, structuralMap));
}
(async () => {
    const values = [];
    for (const c of cases) {
        let restore;
        const cleanup = [];
        const saved = new Map();
        const originalArgs = process.argv;
        if (c.fixture.argv1) process.argv = [originalArgs[0], c.fixture.argv1, ...originalArgs.slice(2)];
        try {
            if (typeof c.userAgent === 'string') {
                const original = Object.getOwnPropertyDescriptor(navigator,'userAgent');
                Object.defineProperty(navigator,'userAgent',{configurable:true,value:c.userAgent});
                restore = () => original ? Object.defineProperty(navigator,'userAgent',original) : delete navigator.userAgent;
            }
            if (c.fixture.pdf_library) {
                if ('PDFJSDev' in globalThis) throw Error();
                const event = c.fixture.shared_util ? require('node:crypto').randomUUID() : null;
                globalThis.PDFJSDev = Object.freeze({eval(key) {
                    if (event && key === 'INTERNAL_EVT') return event;
                    throw Error();
                }, test(flag) {
                    if (flag === 'LIB' || flag === 'GENERIC') return true;
                    if (c.fixture.shared_util && flag === 'SKIP_BABEL') return true;
                    if (c.fixture.shared_util && ['WORKER_THREAD','TESTING'].includes(flag)) return false;
                    if (flag === 'MOZCENTRAL') return false;
                    throw Error();
                }});
                cleanup.push(() => delete globalThis.PDFJSDev);
            }
            if (c.fixture.profile?.startsWith('browser-')) {
                const href = 'https://local.example.invalid/';
                globalThis.window = {location:{href}};
                globalThis.document = {baseURI:c.fixture.profile === 'browser-base' ?
                    'https://other.example.invalid/nested/' : href};
                cleanup.push(()=>{delete globalThis.window;delete globalThis.document;});
            }
            let spawn;
            if (c.fixture.spawn_module) {
                if (!registerHooks) throw Error();
                spawn = await import('/trial/' + c.fixture.spawn_module);
                spawn.reset(c.fixture);
            }
            const coverage = c.fixture.tracked && coverageCommands(c, cleanup);
            if (c.fixture.vite_lexer) {
                await import('/trial/packages/vite/src/node/index.ts');
                const lexer = await import('/trial/packages/vite/src/node/es-module-lexer.ts');
                await lexer.initEsModuleLexer();
            }
            if (c.fixture.env?.PROMPTFOO_CONFIG_DIR) {
                saved.set('PROMPTFOO_CONFIG_DIR', process.env.PROMPTFOO_CONFIG_DIR);
                process.env.PROMPTFOO_CONFIG_DIR = '/tmp';
            }
            const override = (object, key, value) => {
                const descriptor = Object.getOwnPropertyDescriptor(object, key);
                Object.defineProperty(object, key, {configurable:true, writable:true, value});
                cleanup.push(() => descriptor ? Object.defineProperty(object,key,descriptor) : delete object[key]);
            };
            let element;
            if (c.fixture.component_dom) {
                const {Window} = require('/opt/dom/node_modules/happy-dom');
                const window = new Window({settings:{disableJavaScriptEvaluation:true,
                    disableJavaScriptFileLoading:true,disableCSSFileLoading:true,disableIframePageLoading:true}});
                cleanup.push(() => window.close());
                element = window.Element;
                for (const key of ['window','document','HTMLElement','Element','Node','CustomEvent','MutationObserver'])
                    override(globalThis,key,window[key]);
            }
            if (c.fixture.indexed_db) {
                const db = require('/node_modules/fake-indexeddb');
                override(globalThis,'indexedDB',new db.IDBFactory());
                override(globalThis,'IDBKeyRange',db.IDBKeyRange);
            }
            let mod;
            if (['other-config','test-id'].includes(c.fixture.profile)) mod = await import('/trial/'+c.source+'?compile');
            else if (c.fixture.store_writes || entries.includes(c.source) || ['tsconfig_src','tsconfig_root','tsconfig_tilde'].includes(c.fixture.environment_profile))
                mod = await bundleTypescript(c.source);
            else try {
                mod = useCommonJS('file:///trial/'+c.source) ? require('/trial/'+c.source) : await import('/trial/' + c.source);
            }
            catch (err) {
                if (!(err instanceof SyntaxError || err.code === 'ERR_MODULE_NOT_FOUND') ||
                    !c.source.endsWith('.ts') || !registerHooks || !fs.existsSync(compiler)) throw err;
                mod = await import('/trial/' + c.source + '?compile');
            }
            if (c.fixture.a11y) {
                const plugin = await bundleTypescript('src/plugins/a11y.ts');
                mod.extend([plugin.default]);
            }
            if (c.fixture.node_backend) {
                const backend = await import('/trial/' + c.fixture.node_backend);
                mod.setBigIntegerBackend(backend.nodeBackend);
            }
            if (c.fixture.local_plugins) {
                const [first, second, prefix, option] = c.fixture.local_plugins;
                mod.default.extend((o, cls, factory) => {
                    cls.prototype.newApi = () => first;
                    factory.newFunc = () => second;
                });
                mod.default.extend((o, cls) => {
                    cls.prototype.newApiWithConfig = () => prefix + (o || '');
                }, option);
            }
            if (c.locale) {
                const name = JSON.parse(fs.readFileSync('/trial/package.json', 'utf8')).name;
                const url = 'file:///trial/'+c.locale.path;
                registrations.set(url, {name, source:'file:///trial/'+c.source});
                await import(url);
                for (const path of c.locale.plugins) {
                    const plugin = await import('file:///trial/'+path);
                    mod.default.extend(plugin.default);
                }
            }
            for (const [key, value] of Object.entries(c.fixture.env ?? {})) {
                if (!saved.has(key)) saved.set(key, process.env[key]);
                if (value === null) delete process.env[key];
                else process.env[key] = value;
            }
            for (const [key, version] of Object.entries(c.fixture.versions ?? {})) {
                override(process.versions, key, version);
            }
            if (c.fixture.records) {
                mod.resetMentionRegistry();
                if (c.fixture.registry_clock) {
                    const now = Date.parse(c.fixture.registry_clock);
                    override(Date,'now',() => now);
                }
                for (const [method,...args] of c.fixture.records) {
                    if (!['recordSender','recordMention'].includes(method)) throw Error();
                    mod[method](...args);
                }
            }
            if (c.fixture.turns) {
                mod.resetAllBotLoops();
                for (const [chat, later] of c.fixture.turns)
                    mod.noteBotTurnAndCheck(chat,undefined,c.fixture.origin+(later ? mod.BOT_LOOP_IDLE_RESET_MS+1 : 0));
            }
            if (c.fixture.path_platform)
                override(process,'platform',c.fixture.path_platform === 'win32' ? 'win32' : 'linux');
            if (c.fixture.text_nodes) {
                const {window} = new (require('/node_modules/jsdom').JSDOM)('<!doctype html><body></body>');
                cleanup.push(() => window.close());
                for (const key of ['window','document','NodeFilter','Node']) override(globalThis,key,window[key]);
                window.HTMLElement.prototype.scrollIntoView = () => {};
                for (const [text, tag, visible] of c.fixture.text_nodes) {
                    const el = window.document.createElement(tag);
                    el.textContent = text;
                    el.checkVisibility = () => visible;
                    window.document.body.appendChild(el);
                }
                for (let n = 0; n < c.fixture.previous_searches; ++n) (0, mod[c.name])(...c.args);
            }
            if (c.fixture.storage_writes) {
                const storage = new Map();
                override(globalThis, 'localStorage', {
                    getItem: key => storage.get(key) ?? null,
                    setItem: (key, value) => { storage.set(key, value); },
                    removeItem: key => { storage.delete(key); },
                    clear: () => storage.clear()
                });
                if (c.fixture.binding) {
                    const [invalid, code, syncedAt] = c.fixture.binding;
                    let step = 0;
                    override(globalThis, 'fetch', async (url, options) => {
                        const path = new URL(url).pathname + new URL(url).search;
                        if (++step === 1 && path === '/api/chong-code/check?code='+code)
                            return Response.json({exists:true, available:false});
                        if (step === 2 && path === '/api/chong-code/'+code+'/sync' && options?.method === 'POST')
                            return Response.json({code, syncedAt, items:[]});
                        step = -100;
                        throw Error();
                    });
                    await mod.bindExistingChongCode(invalid);
                    if (step) throw Error();
                    await mod.bindExistingChongCode(code);
                    if (step !== 2) throw Error();
                }
                for (const [method, ...args] of c.fixture.storage_writes) {
                    if (!['toggleMark','removeMark','setChongCode','clearChongCode','saveLocale'].includes(method))
                        throw Error();
                    (0, mod[method])(...args);
                }
            }
            let fetches = 0;
            if (c.fixture.offline_body) override(globalThis, 'fetch', async (input, init) => {
                const url = input instanceof Request ? input.url : String(input);
                const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
                if (++fetches !== 1 || method !== 'GET' || !/^https:\\/\\/api[.]pwnedpasswords[.]com\\/range\\/[A-F0-9]{5}$/.test(url))
                    throw Error();
                return new Response(c.fixture.offline_body, {status:200});
            });
            if (c.fixture.parallelism) override(require('node:os'), 'availableParallelism', () => c.fixture.parallelism);
            if (c.fixture.width) {
                const width = c.fixture.width;
                override(process.stdout, 'columns', undefined);
                for (const [key, target] of [['process.stdout',process.stdout],['tty',require('node:tty')]]) {
                    override(target, 'getWindowSize', width[key] ? () => width[key] : undefined);
                }
            }
            if (c.fixture.runtime) {
                override(globalThis, c.fixture.runtime, c.fixture.runtime === 'navigator' ? {userAgent:'Cloudflare-Workers'} : {});
                override(globalThis, 'process', {versions:{node:c.fixture.node}});
            }
            if ('cookie_store' in c.fixture) {
                const rows = c.fixture.cookie_store;
                override(globalThis, 'cookieStore', rows === null ? undefined : {
                    get: async key => {
                        if (rows.length !== 1 || key !== rows[0][0]) throw Error();
                        return {name:key, value:rows[0][1]};
                    },
                    getAll: async () => rows.map(([name, value]) => ({name, value})),
                });
            }
            if ('cookie_stub' in c.fixture) {
                const cookie = c.fixture.cookie_stub;
                override(globalThis, 'document', cookie === null ? undefined : {cookie});
            }
            if (c.fixture.cookie_setup) {
                const {JSDOM} = require('/node_modules/jsdom');
                const {window} = new JSDOM('', {url:'https://local.example.invalid/'});
                cleanup.push(() => window.close());
                override(globalThis, 'document', window.document);
                for (const [op, key, value] of c.fixture.cookie_setup) {
                    if (op === 'raw') document.cookie = key;
                    else if (op === 'set') mod.set(key, value);
                    else throw Error();
                }
            }
            if (Object.hasOwn(c.fixture, 'stdin_tty'))
                override(process.stdin, 'isTTY', c.fixture.stdin_tty ?? undefined);
            if (c.fixture.document) {
                const {JSDOM} = require('/node_modules/jsdom');
                const {window} = new JSDOM('');
                cleanup.push(() => window.close());
                override(globalThis, 'window', window);
                override(globalThis, 'document', window.document);
                override(globalThis, 'CSS', {escape:require('/node_modules/css.escape')});
                let meta;
                for (const [op, text] of c.fixture.document) {
                    if (op === 'create') meta = document.createElement('meta');
                    else if (op === 'append') document.head.appendChild(meta);
                    else if (op === 'remove') meta.remove();
                    else if (op === 'global') override(globalThis, '__webpack_nonce__', text);
                    else if (op === 'read') mod.getNonce();
                    else if (op === 'reset') mod.resetNonceCache();
                    else if (op === 'nonce') meta.nonce = text;
                    else meta.setAttribute(op, text);
                }
            }
            if (c.fixture.window) {
                if ('window' in globalThis) throw Error();
                globalThis.window = {document: {}};
            }
            const p = c.fixture.profile;
            let checked;
            if (c.fixture.azure) {
                const mocks = packageMocks(p,override);
                (await import('/trial/eng/tools/ci-runner/src/spawn.js')).bind(mocks.take);
                checked = mocks.verify;
            }
            if (p === 'runtime-info' || p === 'runtime-error') {
                const info = require('/trial/lib/shared/runtime-info.js');
                let calls = 0;
                override(info,'environment',()=>{calls++; if (p === 'runtime-error') throw Error('There was an error!');});
                checked = ()=>calls===1;
            }
            if (['ios-old','ios-new','desktop','desktop-css'].includes(p)) {
                override(globalThis,'navigator',{userAgent:p.startsWith('ios-') ?
                    'Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X)' : 'Mozilla/5.0'});
                if (p === 'ios-new' || p === 'desktop-css')
                    override(globalThis,'CSS',{supports:q=>q==='overflow-anchor: auto'});
                mod._resetIOSDetectionForTests();
            }
            if (p?.startsWith('loader-') || p?.startsWith('report-')) {
                const report = {excludeNetwork:false,getReport:()=>({header:p==='report-glibc'?{glibcVersionRuntime:'2.39'}:{}})};
                override(process,'platform','linux');
                override(process,'report',p.startsWith('loader-')?undefined:report);
                if (p.startsWith('loader-')) {
                    const sync = require('node:module').syncBuiltinESMExports;
                    const original = fs.readdirSync;
                    let calls = 0;
                    cleanup.push(sync);
                    override(fs,'readdirSync',(path,...rest)=>{
                        if (path !== '/lib') return original(path,...rest);
                        calls++;
                        return [p==='loader-musl'?'ld-musl-x86_64.so.1':'libc.so.6'];
                    });
                    sync();
                    checked = ()=>calls===1;
                } else checked = ()=>!report.excludeNetwork;
            }

            if (['open','queue','wal'].includes(p)) {
                const db = await mod.getDb();
                const insert = 'INSERT INTO writes DEFAULT VALUES';
                if (p === 'queue') {
                    await db.run('CREATE TABLE writes (id INTEGER PRIMARY KEY)');
                    const {EventEmitter,once} = require('node:events');
                    const gate = new EventEmitter();
                    const started = once(gate,'started');
                    const assert = require('node:assert/strict');
                    const transaction = db.transaction(async tx => {
                        await tx.run('INSERT INTO writes VALUES (1)');
                        await assert.rejects(db.run('INSERT INTO writes VALUES (9)').execute(),
                            err => /transaction handle/.test(String(err.cause)));
                        gate.emit('started');
                        await once(gate,'release');
                        await assert.rejects(mod.closeDb(), /inside a transaction/);
                        await tx.run('INSERT INTO writes VALUES (2)');
                    });
                    await Promise.race([started,transaction]);
                    const pending = [transaction,db.run('INSERT INTO writes VALUES (3)').execute(),mod.closeDb(),mod.closeDb()];
                    try {
                        await assert.rejects(mod.getDb(), /closing/);
                        await assert.rejects(db.run('INSERT INTO writes VALUES (4)').execute(),
                            err => /closing/.test(String(err.cause)));
                        await assert.rejects(db.transaction(async () => {}), /closing/);
                    } finally {
                        gate.emit('release');
                    }
                    await Promise.all(pending);
                } else if (p === 'wal') {
                    const {createClient} = await import('@libsql/client/node');
                    const file = mod.getDbPath();
                    const other = createClient({url:require('node:url').pathToFileURL(file).href});
                    cleanup.push(() => other.close());
                    await db.run('PRAGMA wal_autocheckpoint = 0');
                    await db.run('CREATE TABLE writes (id INTEGER PRIMARY KEY)');
                    await db.run(insert);
                    if (!fs.statSync(file+'-wal').size) throw Error();
                    const tx = await other.transaction('write');
                    await db.run('PRAGMA busy_timeout = 0');
                    const release = require('node:timers/promises').setTimeout(300).then(() => tx.rollback());
                    await Promise.all([release,db.run(insert).execute(),mod.closeDb()]);
                }
            }
            if (['author-route','email-route'].includes(p)) {
                const update = p === 'author-route';
                const {bind} = await import('/trial/src/server/routes/'+(update?'eval':'user')+'.ts');
                const id = 'eval-2025-01-01T00:00:00';
                let saves = 0;
                const record = {id, save:async () => {saves++;}};
                const handler = bind({...mod, z:require('zod').z,
                    Eval:{findById:async key => key === id ? record : undefined},
                    ...(await import('/trial/src/types/api/'+(update?'eval':'user')+'.ts')),
                    ...(await import('/trial/src/server/utils/errors.ts'))});
                mod.setUserEmail(update ? '' : 'old@example.com');
                for (const body of update ? [{author:'first@example.com'},{author:'second@example.com'}] : [{}]) {
                    const res = {code:200,status(code){this.code=code;return this;},json(data){this.body=data;}};
                    await handler({params:{id},body},res);
                    if (!res.body || res.code !== (update ? 200 : 400) || (update && record.author !== body.author)) throw Error();
                }
                if (saves !== (update ? 2 : 0)) throw Error();
            }
            if (p?.startsWith('trace-')) {
                const {bind} = await import('/trial/src/evaluator/engine.ts');
                const controller = new AbortController();
                const config = {enabled:true,localExport:true,serviceName:'other',debug:false};
                if (p === 'trace-failure') mod.initializeOtel(config);
                let entered = false, ran = false, closed = false, initialized = false;
                const failure = Error('startup failed');
                const evaluator = bind({...mod,logger:{debug(){}},cliState:{},redteamProviderManager:{setRateLimitRegistry(){}},
                    getDefaultOtelConfig:()=>config,isTracingEnabledForSuite:s=>s.tracing.enabled,
                    isOtlpReceiverStarted:()=>false,stopOtlpReceiverIfNeeded:async()=>{},
                    startOtlpReceiverIfNeeded:async()=>{
                        entered = true;
                        if (p === 'trace-failure') throw failure;
                        if (p === 'trace-abort') {
                            queueMicrotask(()=>controller.abort());
                            return new Promise(()=>{});
                        }
                        return true;
                    }});
                Object.assign(evaluator,{testSuite:{providers:[],tracing:{enabled:true}},store:{id:'local',persisted:true},
                    fileWriters:[{close:async()=>{closed=true;}}],
                    _runEvaluation:async()=>{ran=true;initialized=mod.isOtelInitialized();}});
                let error;
                try {await evaluator.evaluateWithResources({providerAbortSignal:controller.signal});}
                catch (err) {error=err;}
                if (!entered || !closed || ran !== (p === 'trace-run') || (ran && !initialized) ||
                    error !== (p === 'trace-failure' ? failure : controller.signal.reason)) throw Error();
            }
            if (p === 'no-process') override(globalThis,'process',undefined);
            if (p === 'other-config') mod.configure({other:123});
            if (p === 'test-id') mod.configure({testIdAttribute:'new-id'});
            if (['inherited-proxy','own-proxy','parent-bypass'].includes(p))
                override(Object.prototype,'http_proxy','http://inherited.local:1');
            if (p === 'inherited-proxy') {
                override(Object.prototype,'HTTPS_PROXY','http://inherited.local:2');
                override(Object.prototype,'all_proxy','http://inherited.local:3');
            }
            if (p === 'own-bypass') override(Object.prototype,'no_proxy','*');
            if (p === 'parent-bypass') override(Object.prototype,'NO_PROXY','*');
            if (['parent-proxy','parent-bypass'].includes(p))
                override(process,'env',Object.create({HTTP_PROXY:'http://proxy.local:8080'}));
            if (['spanish','unsupported','fallback','spanish-fallback'].includes(p)) {
                const url = 'file:///trial/src/locale/es.js';
                registrations.set(url, {name:'dayjs', source:'file:///trial/'+c.source});
                const es = (await import(url)).default;
                const unsupported = 'not_supported_locale_string';
                if (p === 'spanish') mod.default.locale(es);
                else {
                    mod.default.locale(unsupported);
                    if (p !== 'unsupported') mod.default.locale('es');
                    if (p === 'spanish-fallback') mod.default.locale(unsupported);
                }
                cleanup.push(() => mod.default.locale('en'));
            }
            if (['idle','verbose','restored'].includes(p)) {
                const {PassThrough} = require('node:stream');
                for (const key of ['stdin','stdout','stderr'])
                    override(process,key,Object.assign(new PassThrough(),{isTTY:true}));
                const input = process.stdin;
                input.isRaw = false;
                input.setRawMode = on => {input.isRaw = on;};
                mod.setLogLevel('info');
                const api = await import('/trial/src/util/verboseToggle.ts');
                const options = {onInterrupt:()=>{}};
                cleanup.push(api.initVerboseToggle(options));
                api.initVerboseToggle(options);
                if (!api.isVerboseToggleActive()) throw Error();
                input.write('x');
                if (p !== 'idle') input.write('v');
                if (p === 'restored') input.write('V');
            }
            if (c.fixture.csv_suite) {
                const state = (await import('/trial/src/cliState.ts')).default;
                const old = state.config;
                state.config = {env:{PROMPTFOO_CSV_DELIMITER:c.fixture.csv_suite}};
                cleanup.push(() => {state.config = old;});
            }
            if (c.fixture.layers) {
                const api = await import('/trial/src/envOverrides.ts');
                api.setEnvOverridesProvider(layer => c.fixture.layers[layer], {providerLayer:true});
                cleanup.push(() => api.setEnvOverridesProvider(undefined));
            }
            if (c.fixture.namespace !== undefined) {
                mod.enable(c.fixture.namespace);
                if (c.fixture.disabled) mod.disable();
            }
            if (c.fixture.intercept) {
                const [path, method, key, value] = c.fixture.intercept;
                const api = await import('/trial/' + path);
                api.externalDataInterceptor[method](key, value);
            }
            if (c.fixture.store_writes) {
                const store = mod.default;
                if (c.fixture.indexed_db) {
                    store.isFake(false);
                    store.config("store2", "store");
                    await store.clear();
                    if (store.isFake()) throw Error();
                } else store.clearAll();
                for (const args of c.fixture.store_writes) {
                    if (args[2] === 'increment') await store(args[0], n => (n ?? 0) + args[1]);
                    else await store(...args);
                }
            }
            const receiver = c.setup?.receiver ? mod.default : undefined;
            if (c.setup) {
                const setup = c.setup.receiver ? receiver[c.setup.name](...c.setup.args) :
                    (0, mod[c.setup.name])(...c.setup.args);
                if (setup && typeof setup.then === 'function') throw Error();
            }
            for (const key of c.setup?.snapshots ?? []) {
                if (!Array.isArray(receiver[key])) throw Error();
                [...receiver[key]];
            }
            if (c.required && mod.default && Object.hasOwn(mod.default, c.name)) mod = mod.default;
            const exported = mod.default && require.cache['/trial/'+c.source]?.exports === mod.default
                && (c.object_method || (typeof mod.default === 'function' && !Object.hasOwn(mod,c.name)))
                && Object.hasOwn(mod.default, c.name) ? mod.default : null;
            if (exported) mod = exported;
            let scoped;
            if (c.fixture.env_rows) scoped = () => {
                let previous, result;
                for (const row of c.fixture.env_rows) {
                    for (const [key, value] of Object.entries(row)) {
                        if (!saved.has(key)) saved.set(key, process.env[key]);
                        if (value === null) delete process.env[key];
                        else process.env[key] = value;
                    }
                    result = (0, mod[c.name])(...c.args);
                    const flag = c.steps.length ? Object.getOwnPropertyDescriptor(result,c.steps[0][1])?.value : result;
                    if (typeof flag !== 'boolean' || (previous !== undefined && previous !== flag)) throw Error();
                    previous = flag;
                }
                return result;
            };
            if (['file','empty','template','previous','previous-path'].includes(p)) {
                const state = (await import('/trial/src/cliState.ts')).default;
                if (p.startsWith('previous')) {
                    const old = state.config;
                    state.config = {env:{OPENAI_API_KEY:p === 'previous' ? 'previous-key' : 'previous.json'}};
                    cleanup.push(() => {state.config = old;});
                } else {
                    const suite = p === 'empty' ? {OPENAI_API_KEY:''} :
                        p === 'template' ? {PROMPTFOO_DISABLE_TEMPLATE_ENV_VARS:'true'} : undefined;
                    scoped = () => state.withEnvFileOverrides({OPENAI_API_KEY:'file-key'},
                        () => state.withEnv(suite, () => (0, mod[c.name])(...c.args)));
                }
            }
            const raw = scoped ? scoped() : c.fixture.provider_retries !== undefined ? await providerContext(c, mod[c.name]) :
                c.construct ? new mod[c.name](...c.args) : exported ? exported[c.name](...c.args) :
                c.setup?.receiver ? receiver[c.name](...c.args) : (0, mod[c.name])(...c.args);
            let value = c.awaited ? await raw : raw;
            if (c.fixture.block_bun_spawn && (await import(blockedBun)).attempted) throw Error();
            if (c.fixture.offline_body && fetches !== 1) throw Error();
            if (coverage && !coverage()) throw Error();
            if (checked && !checked()) throw Error();
            if (spawn && spawn.calls !== 1) throw Error();
            for (const [kind, key, args] of c.steps) {
                if (kind === 'method') value = value[key](...args);
                else {
                    const prop = Object.getOwnPropertyDescriptor(value, key);
                    if (prop && Object.hasOwn(prop, 'value')) value = prop.value;
                    else if (!prop && element && kind === 'attribute' && key === 'className' &&
                        value instanceof element) value = value.className;
                    else if (!prop && kind === 'attribute' && c.source === 'index.js' && c.name === 'default' &&
                        c.steps.length === 1 && c.args.length === 1 && c.args[0] !== null &&
                        Object.getPrototypeOf(c.args[0]) === Object.prototype && Object.hasOwn(c.args[0],key) &&
                        /^[a-zA-Z][a-zA-Z0-9]{0,63}$/.test(key) && !(key in Object.prototype) &&
                        require('node:util').types.isProxy(value)) value = Reflect.get(value,key);
                    else if (!prop && kind === 'attribute' && key === 'hostname' &&
                        Object.getPrototypeOf(value) === urlPrototype) value = readHostname(value);
                    else if (!prop && key === 'length' && ArrayBuffer.isView(value)) {
                        const proto = Object.getPrototypeOf(Uint8Array.prototype);
                        value = Object.getOwnPropertyDescriptor(proto, 'length').get.call(value);
                    } else if (!prop && c.construct && kind === 'attribute' &&
                        Object.getPrototypeOf(raw) === mod[c.name].prototype) {
                        let proto = Object.getPrototypeOf(value);
                        let descriptor;
                        for (let depth=0; depth<2 && proto && proto !== Object.prototype; depth++) {
                            descriptor = Object.getOwnPropertyDescriptor(proto, key);
                            if (descriptor) break;
                            proto = Object.getPrototypeOf(proto);
                        }
                        if (!descriptor?.get) throw Error();
                        value = descriptor.get.call(value);
                    } else throw Error();
                }
            }
            if (c.predicate) {
                if (require('node:util').types.isPromise(value)) throw Error();
                value = Boolean(value);
            }
            if (c.structural_map && c.name === 'cleanEnv' && ['src/index.ts','src/index.js'].includes(c.source) &&
                c.args.length === 2 && Object.keys(c.args[0]).length === 1 && Object.keys(c.args[1]).length === 0 &&
                ['production','development','test'].includes(c.args[0].NODE_ENV) &&
                value && Object.isFrozen(value) && Reflect.ownKeys(value).length === 5 &&
                [null,Object.prototype].includes(Object.getPrototypeOf(value)) && !('toJSON' in value)) {
                const flags = ['isProduction','isProd','isDevelopment','isDev','isTest'];
                for (const key of flags) {
                    const field = Object.getOwnPropertyDescriptor(value,key);
                    if (!field || field.enumerable || typeof field.value !== 'boolean') throw Error();
                }
                // Structural equality compares enumerable keys only. No arbitrary getters.
                value = Object.fromEntries(Object.entries(value));
            }
            if (!valid(value,0,c.structural_map) || JSON.stringify(value).length > 1024) throw Error();
            values.push([value]);
        } catch (err) {
            const code = err?.code;
            values.push(['ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND'].includes(code) ? 'missing_module' :
                code === 'ENOENT' ? 'missing_file' : 'runtime_error');
        } finally {
            for (const [key, value] of saved) {
                if (value === undefined) delete process.env[key];
                else process.env[key] = value;
            }
            for (const undo of cleanup.reverse()) undo();
            if (c.fixture.window) delete globalThis.window;
            if (c.fixture.argv1) process.argv = originalArgs;
            if (restore) restore();
        }
    }
    emitResults(JSON.stringify(values));
})();
"""
