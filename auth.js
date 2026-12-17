"use strict";
const API = "https://namjusnfnpkonoclruqr.supabase.co/auth/v1";
const PUBLIC_KEY = "sb_publishable_zklT8spRSc-igp_J6ei6zg_5dBomWP6";
const d = document;
const el = id => d.getElementById(id);
const strings = {
 en:{title:"Account security",confirm:"Confirm your email",recover:"Reset your password",confirmHint:"Select Confirm email to verify your RetroVault account.",recoverHint:"Choose a new password of at least 12 characters.",missing:"Open a fresh verification or recovery link from your email. If you already confirmed your account, sign in on your Vita.",confirmButton:"Confirm email",resetButton:"Set new password",password:"New password",repeat:"Repeat new password",mismatch:"Passwords must match and contain 12–128 characters.",busy:"Connecting securely…",verified:"Email confirmed. You can now sign in on your Vita.",reset:"Password changed. Sign in again on your Vita.",failed:"This request could not be completed. Request a fresh link in RetroVault and try again.",note:"Return to RetroVault on your Vita when finished."},
 de:{title:"Kontosicherheit",confirm:"E-Mail bestätigen",recover:"Passwort zurücksetzen",confirmHint:"Bestätige deine E-Mail, um dein RetroVault-Konto zu verifizieren.",recoverHint:"Wähle ein neues Passwort mit mindestens 12 Zeichen.",missing:"Öffne einen neuen Bestätigungs- oder Wiederherstellungslink aus deiner E-Mail. Wenn dein Konto bereits bestätigt wurde, melde dich auf deiner Vita an.",confirmButton:"E-Mail bestätigen",resetButton:"Neues Passwort speichern",password:"Neues Passwort",repeat:"Neues Passwort wiederholen",mismatch:"Die Passwörter müssen übereinstimmen und 12–128 Zeichen enthalten.",busy:"Sichere Verbindung…",verified:"E-Mail bestätigt. Du kannst dich jetzt auf deiner Vita anmelden.",reset:"Passwort geändert. Melde dich erneut auf deiner Vita an.",failed:"Die Anfrage konnte nicht abgeschlossen werden. Fordere in RetroVault einen neuen Link an.",note:"Kehre anschließend zu RetroVault auf deiner Vita zurück."},
 es:{title:"Seguridad de la cuenta",confirm:"Confirma tu correo",recover:"Restablece tu contraseña",confirmHint:"Pulsa Confirmar correo para verificar tu cuenta de RetroVault.",recoverHint:"Elige una contraseña nueva de al menos 12 caracteres.",missing:"Abre un enlace nuevo de verificación o recuperación de tu correo. Si ya confirmaste tu cuenta, inicia sesión en tu Vita.",confirmButton:"Confirmar correo",resetButton:"Guardar contraseña nueva",password:"Contraseña nueva",repeat:"Repite la contraseña",mismatch:"Las contraseñas deben coincidir y contener 12–128 caracteres.",busy:"Conectando de forma segura…",verified:"Correo confirmado. Ya puedes iniciar sesión en tu Vita.",reset:"Contraseña cambiada. Inicia sesión de nuevo en tu Vita.",failed:"No se pudo completar la solicitud. Pide un enlace nuevo en RetroVault.",note:"Cuando termines, vuelve a RetroVault en tu Vita."}
};
let params = new URLSearchParams(location.hash.slice(1));
let kind = params.get("type");
let token = params.get("token_hash");
const allowed = (kind === "email" || kind === "recovery") && typeof token === "string" && /^[A-Za-z0-9_-]{16,256}$/.test(token);
if (!allowed) { kind = ""; token = null; }
params = null;
// Remove sensitive link material from the address bar before any request.
history.replaceState(null, "", location.pathname);
let lang = (navigator.language || "en").slice(0,2);
if (!strings[lang]) lang = "en";
el("lang").value = lang;
let state = allowed ? "ready" : "missing";
let locked = false;
function render() {
  const t = strings[lang];
  d.documentElement.lang = lang;
  el("heading").textContent = kind === "email" ? t.confirm : kind === "recovery" ? t.recover : t.title;
  el("message").textContent = state === "ready" ? (kind === "email" ? t.confirmHint : t.recoverHint) : t[state];
  el("action").hidden = !["ready","mismatch","busy"].includes(state);
  el("passwords").hidden = kind !== "recovery";
  el("passwordLabel").textContent = t.password;
  el("repeatLabel").textContent = t.repeat;
  el("password").required = el("repeat").required = kind === "recovery";
  el("submit").textContent = kind === "email" ? t.confirmButton : t.resetButton;
  el("submit").disabled = locked;
  el("note").textContent = t.note;
}
el("lang").addEventListener("change",()=>{lang = strings[el("lang").value] ? el("lang").value : "en";render();});
async function auth(path, method, body, bearer) {
  const headers = {"apikey":PUBLIC_KEY,"Content-Type":"application/json"};
  if (bearer) headers.Authorization = "Bearer " + bearer;
  const response = await fetch(API+path, {method,headers,body:JSON.stringify(body),cache:"no-store",credentials:"omit",redirect:"error",referrerPolicy:"no-referrer"});
  if (!response.ok) throw new Error("Request failed");
  return response.status === 204 ? {} : await response.json();
}
el("action").addEventListener("submit",async event=>{
  event.preventDefault();
  if (locked || !token) return;
  let password = el("password").value;
  if (kind === "recovery" && (password.length < 12 || password.length > 128 || password !== el("repeat").value)) {state="mismatch";render();return;}
  locked=true;state="busy";render();
  let bearer=null;
  try {
    const currentToken = token; token=null;
    const verified = await auth("/verify","POST",{token_hash:currentToken,type:kind});
    bearer=typeof verified.access_token==="string" ? verified.access_token : null;
    if (kind === "recovery") {
      if (!bearer) throw new Error("No recovery session");
      await auth("/user","PUT",{password},bearer);
      state="reset";
    } else state="verified";
  } catch (_) {state="failed";}
  finally {
    password="";el("password").value="";el("repeat").value="";
    // The browser is not a permanent sign-in client. Do not retain tokens.
    if (bearer) {try {await auth("/logout?scope=local","POST",{},bearer);} catch (_) {}}
    bearer=null;render();
  }
});
render();
