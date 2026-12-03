(() => {
 'use strict';
 const search=document.getElementById('settings-search');if(!search)return;
 const results=document.getElementById('settings-search-results'),content=document.getElementById('settings-section-content'),empty=document.getElementById('settings-search-empty');
 search.addEventListener('input',()=>{const text=search.value.trim().toLowerCase(),words=text.split(/\s+/);results.hidden=!text;content.hidden=!!text;let count=0;for(const item of results.querySelectorAll('[data-setting-search]')){item.hidden=!!text&&!words.every(w=>item.dataset.settingSearch.toLowerCase().includes(w));if(!item.hidden)count++;}empty.hidden=count>0;});
 results.addEventListener('click',event=>{const link=event.target.closest('a');if(!link)return;search.value='';results.hidden=true;content.hidden=false;empty.hidden=true;const target=document.getElementById(link.hash.slice(1));if(target?.tagName==='DETAILS')target.open=true;});
 for(const selector of document.querySelectorAll('[data-secret-target]'))selector.addEventListener('change',()=>{const input=document.getElementById(selector.dataset.secretTarget);input.disabled=selector.value!=='replace';input.hidden=input.disabled;input.required=!input.disabled;input.value='';});
 const saveButtons=[];
 for(const form of document.querySelectorAll('.settings-form')){for(const button of form.querySelectorAll('button[type=submit]'))saveButtons.push({button,label:button.textContent});form.addEventListener('submit',()=>{for(const button of form.querySelectorAll('button[type=submit]')){button.disabled=true;button.textContent='Saving…';}});}
 window.addEventListener('pageshow',()=>{for(const input of document.querySelectorAll('.setting-secret~input'))input.value='';for(const {button,label} of saveButtons){button.disabled=false;button.textContent=label;}});
})();
