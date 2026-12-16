import { useEffect, useState } from 'react';
import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { ShieldCheck, FolderLock, FileText, Upload, LogOut, Trash2, Download, Fingerprint, LockKeyhole, Plus, LoaderCircle } from 'lucide-react';

const API = import.meta.env.VITE_API_URL || '';
async function call(url, options = {}) {
  const response = await fetch(API + url, { credentials: 'include', ...options, headers: { ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }), ...(options.headers || {}) } });
  const data = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || 'Request failed');
  return data;
}
const prettySize = n => n < 1024*1024 ? Math.round(n/1024)+' KB' : (n/1024/1024).toFixed(1)+' MB';

export default function App() {
  const [user,setUser] = useState(null);
  const [docs,setDocs] = useState([]);
  const [mode,setMode] = useState('login');
  const [email,setEmail] = useState('');
  const [password,setPassword] = useState('');
  const [otp,setOtp] = useState('');
  const [pending,setPending] = useState(false);
  const [notice,setNotice] = useState('');
  const [error,setError] = useState('');
  const [category,setCategory] = useState('aadhaar');

  async function refresh() { const d = await call('/api/documents'); setDocs(d.documents); }
  useEffect(() => { call('/api/auth/me').then(x => { setUser(x.user); }).catch(()=>{}); }, []);
  useEffect(() => { if(user) refresh().catch(e=>setError(e.message)); }, [user]);

  async function submitAuth(e) {
    e.preventDefault(); setError(''); setNotice(''); setPending(true);
    try {
      if (mode === 'register') {
        await call('/api/auth/register',{method:'POST',body:JSON.stringify({email,password})});
        setMode('verify'); setNotice('Account created. Check your email for the six-digit code.');
      } else if (mode === 'verify') {
        const d = await call('/api/auth/verify-email',{method:'POST',body:JSON.stringify({email,otp})});
        setUser(d.user);
      } else {
        const d = await call('/api/auth/login',{method:'POST',body:JSON.stringify({email,password})});
        setUser(d.user);
      }
    } catch(e) { setError(e.message); } finally { setPending(false); }
  }

  async function addPasskey() {
    setError(''); setNotice(''); setPending(true);
    try {
      const options = await call('/api/auth/passkey/register-options',{method:'POST'});
      const attestation = await startRegistration({ optionsJSON: options });
      const result = await call('/api/auth/passkey/register-verify',{method:'POST',body:JSON.stringify(attestation)});
      setNotice(result.message);
    } catch(e) { setError(e.message || 'Passkey setup cancelled.'); } finally { setPending(false); }
  }

  async function passkeyLogin() {
    setError(''); setPending(true);
    try {
      const { options, userId } = await call('/api/auth/passkey/login-options',{method:'POST',body:JSON.stringify({email})});
      const assertion = await startAuthentication({ optionsJSON: options });
      const result = await call('/api/auth/passkey/login-verify',{method:'POST',body:JSON.stringify({userId,response:assertion})});
      setUser(result.user);
    } catch(e) { setError(e.message || 'Passkey login failed.'); } finally { setPending(false); }
  }

  async function upload(e) {
    const file = e.target.files?.[0]; if(!file) return;
    setError(''); setNotice(''); setPending(true);
    try {
      const body = new FormData(); body.append('document',file); body.append('category',category);
      await call('/api/documents',{method:'POST',body}); await refresh(); setNotice('Document encrypted and saved to your locker.');
    } catch(e) { setError(e.message); } finally { setPending(false); e.target.value=''; }
  }

  async function download(doc) {
    try {
      const response = await fetch(API + '/api/documents/' + doc.id + '/download',{credentials:'include'});
      if(!response.ok) throw new Error('Could not download document');
      const blob = await response.blob(); const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href=url; a.download=doc.original_name; a.click(); URL.revokeObjectURL(url);
    } catch(e) { setError(e.message); }
  }

  async function remove(doc) {
    if(!confirm('Delete this document permanently?')) return;
    try { await call('/api/documents/'+doc.id,{method:'DELETE'}); await refresh(); }
    catch(e) { setError(e.message); }
  }

  async function logout() { await call('/api/auth/logout',{method:'POST'}); setUser(null); setDocs([]); }

  if(!user) return <main className="auth-shell"><div className="auth-card">
    <div className="brand"><div className="brand-mark"><FolderLock/></div><div><b>LandLink</b><small>PERSONAL DIGITAL LOCKER</small></div></div>
    <div className="auth-intro"><span className="eyebrow">YOUR DOCUMENTS, YOUR CONTROL</span><h1>{mode==='register'?'Create your locker':mode==='verify'?'Verify your email':'Welcome back'}</h1><p>Securely store and manage your personal documents in one private place.</p></div>
    <form onSubmit={submitAuth}>
      <label>Email address<input type="email" required autoComplete="email" value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@example.com" /></label>
      {mode!=='verify' && <label>Password<input type="password" required minLength={mode==='register'?12:1} autoComplete={mode==='register'?'new-password':'current-password'} value={password} onChange={e=>setPassword(e.target.value)} placeholder={mode==='register'?'At least 12 characters':'Your password'} /></label>}
      {mode==='verify' && <label>Six-digit email code<input inputMode="numeric" maxLength="6" required value={otp} onChange={e=>setOtp(e.target.value)} placeholder="000000" /></label>}
      {error && <div className="alert error">{error}</div>}{notice && <div className="alert">{notice}</div>}
      <button className="primary full" disabled={pending}>{pending?<LoaderCircle className="spin"/>:null}{mode==='register'?'Create account':mode==='verify'?'Verify and enter':'Sign in'}</button>
    </form>
    {mode==='login' && <button className="secondary full" onClick={passkeyLogin} disabled={pending}><Fingerprint size={18}/> Sign in with device passkey</button>}
    <p className="switch">{mode==='login'?<>New here? <button onClick={()=>{setMode('register');setError('');}}>Create an account</button></>:mode==='register'?<>Already registered? <button onClick={()=>{setMode('login');setError('');}}>Sign in</button></>:<button onClick={()=>setMode('login')}>Back to sign in</button>}</p>
    <div className="secure-note"><ShieldCheck size={16}/> Your documents are encrypted before storage.</div>
  </div></main>;

  return <main className="app-shell">
    <aside className="sidebar"><div className="brand"><div className="brand-mark"><FolderLock/></div><div><b>LandLink</b><small>PERSONAL LOCKER</small></div></div>
      <div className="side-label">WORKSPACE</div><div className="side-active"><FolderLock size={18}/> My documents</div>
      <div className="side-bottom"><div className="secure-note"><ShieldCheck size={16}/> Private & encrypted</div><button className="logout" onClick={logout}><LogOut size={17}/> Sign out</button></div>
    </aside>
    <section className="main-content">
      <header className="topbar"><div><span className="eyebrow">PERSONAL WORKSPACE</span><h1>My digital locker</h1></div><div className="user-chip"><div className="avatar">{user.email[0].toUpperCase()}</div><span>{user.email}</span></div></header>
      <div className="welcome"><div><h2>Your important documents, together.</h2><p>Upload, organize and securely access your personal files.</p></div><div className="welcome-icon"><LockKeyhole size={32}/></div></div>
      {error && <div className="alert error">{error}</div>}{notice && <div className="alert">{notice}</div>}
      <div className="section-head"><div><h2>My documents</h2><p>{docs.length} saved {docs.length===1?'document':'documents'}</p></div><div className="upload-control"><select value={category} onChange={e=>setCategory(e.target.value)} aria-label="Document category"><option value="aadhaar">Aadhaar document</option><option value="pan">PAN document</option><option value="other">Other document</option></select><label className="primary upload-button"><Plus size={17}/> Add document<input type="file" accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg" onChange={upload} disabled={pending}/></label></div></div>
      <div className="privacy-banner"><ShieldCheck size={20}/><div><b>Encrypted private storage</b><span>Files are encrypted on the server and only your signed-in account can access them. Max file size: 10 MB.</span></div></div>
      {docs.length===0?<div className="empty"><div className="empty-icon"><FileText size={30}/></div><h3>Your locker is empty</h3><p>Add your first PDF or image to get started.</p></div>:<div className="doc-grid">{docs.map(doc=><article className="doc-card" key={doc.id}><div className="doc-icon"><FileText size={22}/></div><div className="doc-info"><span className="doc-category">{doc.category.toUpperCase()}</span><h3>{doc.original_name}</h3><p>{prettySize(doc.size_bytes)} · {new Date(doc.created_at).toLocaleDateString()}</p></div><div className="doc-actions"><button title="Download" onClick={()=>download(doc)}><Download size={17}/></button><button title="Delete" onClick={()=>remove(doc)}><Trash2 size={17}/></button></div></article>)}</div>}
      <section className="security-panel"><div className="security-icon"><Fingerprint/></div><div className="security-copy"><h3>Enable device passkey</h3><p>Use your device's built-in security (such as Windows Hello, Touch ID or Android biometrics) to sign in. Your biometric data stays on your device.</p></div><button className="secondary" onClick={addPasskey} disabled={pending}>Set up passkey</button></section>
      <footer>LandLink Personal Locker · Independent private document storage · Not an official identity verification service.</footer>
    </section>
  </main>;
}
