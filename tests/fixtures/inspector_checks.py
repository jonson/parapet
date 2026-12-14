"""Read-only Inspector browser checks."""
import time


def inspector_checks(browser, sizes=((1280, 720), (390, 844))):
    """Start on Live. Exercise the UI without saving, copying secrets or capturing page text."""
    def evaluate(js):
        result = browser.js(js)
        if not result:
            raise AssertionError(f'Inspector check failed: {js}')
        return result

    def click(selector):
        evaluate(f'(()=>{{const e=document.querySelector(\'{selector}\');if(!e?.offsetWidth)return false;e.click();return true}})()')

    def visible(selector):
        evaluate(f'!!document.querySelector(\'{selector}\')?.offsetWidth')

    def fits():
        evaluate(f"innerWidth === {width} && document.documentElement.scrollWidth <= innerWidth && document.querySelector('.tp.on').scrollWidth <= innerWidth")

    compact = browser.js("!!document.querySelector('[data-sub=viewers]')")
    checked = []
    for width, height in sizes:
        browser.call('Emulation.setDeviceMetricsOverride', width=width, height=height, deviceScaleFactor=1, mobile=width <= 800)
        time.sleep(.1)
        click('[data-tab=live]')
        for panel in ('text', 'stats', 'picture'):
            click(f'[data-panel={panel}]')
            visible('#'+panel)
            fits()
        evaluate("Array.from(document.querySelectorAll('.seg button')).every(e=>e.scrollWidth<=e.clientWidth && e.clientHeight<40)")
        click('#picture summary')
        visible('select[aria-label="Switch to night"]')
        click('#picture summary')
        click('[data-tab=streams]')
        evaluate('document.getElementById("lv").hidden')
        visible('#addresses .copy-btn')
        fits()
        click('[data-go=encoding]')
        visible('#enc-f1')
        click('#enc-defaults')
        evaluate('document.getElementById("enc-f1").value==="15"')
        fits()
        click('#enc-card button[type=reset]')
        if compact:
            visible('#addresses [data-go=acc-rtsp]')
            evaluate('''(()=>{const rows=[...document.querySelectorAll('#addresses .ur')].filter(
                row=>row.querySelector('code').textContent.startsWith('rtsp://'));
                return rows.length===2 && rows.every(row=>row.querySelector('.copy-btn').dataset.copy===row.querySelector('code').textContent)})()''')
            evaluate("!document.querySelector('#tab-live #rtsp,#addresses [data-go=viewers],.bg,footer,.account')")
            click('[data-tab=status]')
            click('[data-sub=viewers]')
        else:
            click('#addresses [data-go=viewers]')
        visible('#clients')
        click('#viewers [data-go=streams]')
        click('[data-go=acc-rtsp]')
        visible('#acc-rtsp')
        for pane in ('network', 'net-time', 'acc-pw', 'acc-ssh', 'acc-rtsp', 'acc-api',
                     'net-wdt', 'net-syslog', 'acc-fw', 'acc-reset'):
            click('[data-tab=settings]')
            click(f'[data-sub={pane}]')
            visible('#'+pane)
            fits()
            if compact and pane == 'net-time':
                evaluate("getComputedStyle(document.querySelector('#tz-in')).fontSize==='16px'")
                visible('#tz-pick')
            if pane == 'acc-reset':
                for ident in ('rerun-setup', 'factory-reset'):
                    click(f'#{ident} summary')
                    visible(f'#{ident} input[type=password]')
                    click(f'#{ident} summary')
            if pane == 'network':
                for ident in ('rename', 'wifi-edit', 'ip-edit'):
                    click(f'[data-edit={ident}]')
                    visible('#'+ident)
                    fits()
                    click(f'[data-edit={ident}]')
            if width <= 800:
                click('.back')
                visible('#tab-settings .rail')
        click('[data-tab=status]')
        visible('#net-overview')
        fits()
        click('[data-sub=net-logs]')
        visible('#log-source')
        fits()
        click('[data-go=net-syslog]')
        visible('#net-syslog')
        for _ in range(2):
            if not compact:
                click('.account summary')
            else:
                visible('form[action="/logout"] button')
            mode = browser.js('document.documentElement.dataset.mode')
            click('#mode-btn')
            evaluate(f"document.documentElement.dataset.mode!=='{mode}'")
        evaluate("!window.__errs.length")
        checked.append(width)
    return checked
