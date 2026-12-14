// Enhance the existing fields in place. Keep native form submission and password managers working.
document.addEventListener('DOMContentLoaded',function(){
  document.querySelectorAll('.fld input[type=password],#wpass').forEach(function(field){
    var wrap=document.createElement('div'),button=document.createElement('button')
    var label=document.querySelector('label[for="'+field.id+'"]').textContent
    var focused=document.activeElement===field
    wrap.className='secret'
    button.type='button'
    button.setAttribute('aria-controls',field.id)
    field.setAttribute('autocapitalize','none')
    field.setAttribute('autocorrect','off')
    field.spellcheck=false
    function update(){
      button.textContent=field.type==='password'?'Show':'Hide'
      button.setAttribute('aria-label',button.textContent+' '+label.toLowerCase())
    }
    button.onclick=function(){
      field.type=field.type==='password'?'text':'password'
      update()
    }
    update()
    field.parentNode.insertBefore(wrap,field)
    wrap.appendChild(field)
    wrap.appendChild(button)
    if(focused)field.focus()
  })
})
