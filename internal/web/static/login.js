'use strict';
const byID=id=>document.getElementById(id);
const change=location.pathname==='/password';
const secret=byID('secret'),next=byID('next'),again=byID('again'),submit=byID('continue'),errorBox=byID('authError');
if(change){
 document.title='Смена пароля · Beam2PK';
 document.querySelector('h1').textContent='Смена пароля';
 byID('subtitle').textContent='После смены пароля на других устройствах потребуется войти заново.';
 byID('secretLabel').textContent='Текущий пароль';
 byID('change').hidden=byID('back').hidden=false;
 next.required=again.required=true;
 submit.textContent='Сохранить пароль';
}
byID('showPass').onclick=e=>{
 const visible=secret.type==='password';
 for(const field of [secret,next,again])field.type=visible?'text':'password';
 e.currentTarget.textContent=visible?'Скрыть':'Показать';
 e.currentTarget.setAttribute('aria-pressed',String(visible));
};
function warn(message){errorBox.hidden=false;errorBox.textContent=message}
byID('sessionForm').onsubmit=async e=>{
 e.preventDefault();
 if(submit.disabled)return;
 if(change&&next.value===secret.value){warn('Новый пароль совпадает с текущим.');next.focus();return}
 if(change&&([...next.value].length<6||[...next.value].length>128||next.value.trim()!==next.value)){warn('Введите от 6 до 128 символов без пробелов по краям.');next.focus();return}
 if(change&&next.value!==again.value){warn('Пароли не совпадают.');again.focus();return}
 errorBox.hidden=true;
 const label=submit.textContent;
 submit.disabled=true;
 submit.textContent='Проверяем…';
 try{
  const response=await fetch(change?'/api/password':'/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-Beam2PK':'1'},body:JSON.stringify({password:secret.value,next:change?next.value:''})});
  if(response.status===204){
   byID('sessionForm').reset();
   if(change){
    byID('sessionForm').hidden=true;
    document.querySelector('h1').textContent='Пароль изменён';
    byID('subtitle').textContent='Остальные сеансы завершены. На других устройствах войдите с новым паролем.';
    byID('sessionForm').after(byID('back'));
    byID('back').className='primary wide';
    byID('back').focus();
   }else location.replace(location.hash==='#change-password'?'/password':'/');
   return;
  }
  const msg=await response.json();
  warn(msg.error||'Вход не выполнен.');
  secret.select();
 }catch{warn('Не удалось связаться с роутером. Проверьте домашнюю сеть.')}
 finally{submit.disabled=false;submit.textContent=label}
};
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
