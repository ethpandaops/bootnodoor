/* Shared view model for the node list pages (el-nodes, cl-nodes).
   Must be loaded after knockout.min.js.

   The page embeds the initial node list as JSON; start() binds it right away
   and refreshes it over AJAX. Sorting, the summary filters and the text
   filter are applied client side in transform(), so they survive refreshes. */
window.NodeTable = (function () {
  var REFRESH_INTERVAL = 20000;

  var sortKey = ko.observable(null);
  var sortDir = ko.observable(1); /* 1 = asc, -1 = desc */
  var filter = ko.observable('all'); /* all | alive | dead | ipv6 | nonroutable */
  var search = ko.observable('');
  var layer = 'el';
  var table = null;
  var filterBar = null;

  /* ---------- formatting ---------- */

  /* Compact relative time: "42s", "12m", "5h", "3d" (prefixed "in " when the
     timestamp is in the future) */
  function formatAge(timestamp) {
    if (!timestamp) return 'never';
    var diff = Math.floor(Date.now() / 1000) - timestamp;
    var abs = Math.abs(diff);
    var str;
    if (abs < 1) return 'now';
    if (abs < 60) str = abs + 's';
    else if (abs < 3600) str = Math.floor(abs / 60) + 'm';
    else if (abs < 86400) str = Math.floor(abs / 3600) + 'h';
    else if (abs < 3153600000) str = Math.floor(abs / 86400) + 'd';
    else str = '>100y';
    return diff < 0 ? 'in ' + str : str;
  }

  function formatDate(timestamp) {
    if (!timestamp) return 'never';
    /* Values come from peers' records and can be anything: toISOString throws
       outside the Date range, which would abort rendering of the whole list. */
    var d = new Date(timestamp * 1000);
    if (isNaN(d.getTime())) return 'out of range';
    return d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  }

  function toTimestamp(value) {
    var ms = value ? new Date(value).getTime() : 0;
    /* NaN or the Go zero time (year 1) mean "never" */
    return (isNaN(ms) || ms <= 0) ? 0 : Math.floor(ms / 1000);
  }

  function shorten(id, head, tail) {
    id = String(id || '');
    return id.length > head + tail + 1 ? id.slice(0, head) + '\u2026' + id.slice(-tail) : id;
  }

  function pad(value, len) {
    return ('0000000000' + value).slice(-len);
  }

  /* ---------- sort keys ---------- */

  function ip4SortKey(ip) {
    var m = String(ip).match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
    return m ? m.slice(1).map(function (o) { return pad(o, 3); }).join('.') : String(ip);
  }

  /* Expands "2001:db8::1" to eight zero-padded groups so text order matches
     numeric order */
  function ip6SortKey(ip) {
    var halves = String(ip).toLowerCase().split('::');
    var head = halves[0] ? halves[0].split(':') : [];
    var tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
    var groups = head;
    if (halves.length > 1) {
      for (var i = head.length + tail.length; i < 8; i++) groups = groups.concat('0');
      groups = groups.concat(tail);
    }
    return groups.map(function (g) { return pad(g, 4); }).join(':');
  }

  function endpointSortKey(ep, v6) {
    if (!ep.present) return null;
    var host = ep.name ? ep.name.toLowerCase() : (v6 ? ip6SortKey(ep.ip) : ip4SortKey(ep.ip));
    return host + ':' + pad(ep.udp, 5);
  }

  function numOrNull(present, value) {
    return present ? Number(value) || 0 : null;
  }

  /* How to read each sortable column from a NodeViewModel; null means the
     node has no value, which sorts last in either direction */
  var getters = {
    id:       function (n) { return n.ID.toLowerCase(); },
    ip4:      function (n) { return endpointSortKey(n.V4, false); },
    ip6:      function (n) { return endpointSortKey(n.V6, true); },
    tcp:      function (n) { return numOrNull(n.TCPSort > 0, n.TCPSort); },
    quic:     function (n) { return numOrNull(n.QUICSort > 0, n.QUICSort); },
    fork:     function (n) { return n.HasForkData ? n.ForkDigest.toLowerCase() : null; },
    next:     function (n) { return numOrNull(n.ForkNext > 0, n.ForkNext); },
    caps:     function (n) { return n.Caps.length ? n.CapsText : null; },
    protocol: function (n) { return String(n.ProtocolSupport || '').toLowerCase(); },
    att:      function (n) { return numOrNull(n.HasAttnets, n.Attnets); },
    sync:     function (n) { return numOrNull(n.HasSyncnets, n.Syncnets); },
    cgc:      function (n) { return numOrNull(n.HasCGC, n.CGC); },
    client:   function (n) { return n.Client ? n.Client.toLowerCase() : null; },
    enrseq:   function (n) { return Number(n.ENRSeq) || 0; },
    first:    function (n) { return n.FirstSeenTimestamp || 0; },
    last:     function (n) { return n.LastSeenTimestamp || 0; },
    success:  function (n) { return Number(n.SuccessCount) || 0; },
    failures: function (n) { return Number(n.FailureCount) || 0; },
    rtt:      function (n) { return n.AvgRTT > 0 ? n.AvgRTT : null; },
    score:    function (n) { return Number(n.Score) || 0; },
    alive:    function (n) { return n.IsAlive ? 1 : 0; }
  };

  function compare(a, b) {
    if (typeof a === 'number' && typeof b === 'number') {
      if (a === b) return 0;
      return a < b ? -1 : 1;
    }
    a = String(a);
    b = String(b);
    if (a === b) return 0;
    return a < b ? -1 : 1;
  }

  /* ---------- row view models ---------- */

  /* One advertised address family of a node. `ep` is null when the record
     has no address of that family. */
  function EndpointViewModel(ep, v6, node) {
    var self = this;
    var family = v6 ? 'IPv6' : 'IPv4';

    self.present = !!ep;
    self.ip = ep ? ep.IP : '';
    self.name = ep ? (ep.Name || '') : '';
    self.udp = ep ? (ep.UDP || 0) : 0;
    self.tcp = ep ? (ep.TCP || 0) : 0;
    self.quic = ep ? (ep.QUIC || 0) : 0;
    self.scope = ep ? ep.Scope : '';
    self.routable = ep ? !!ep.Routable : true;
    self.dial = ep ? !!ep.Dial : false;
    self.dialTitle = self.dial ? 'The bootnode talks to this node at this endpoint' : null;
    self.text = '-';
    self.title = 'No ' + family + ' address advertised';
    self.cls = 'nl-none';
    self.badge = '';
    self.badgeCls = '';
    self.badgeTitle = null;
    self.stray = '';

    if (ep) {
      var host = ep.IP;
      var addr = (v6 && ep.Scope !== 'invalid') ? '[' + host + ']' : host;
      self.address = self.udp ? addr + ':' + self.udp : addr;
      self.text = ep.Name ? ep.Name + (self.udp ? ':' + self.udp : '') : self.address;
      self.title = 'Advertised ' + family + ' endpoint: ' + self.address +
        (self.udp ? ' (udp)' : ' (no udp port)') +
        (self.tcp ? ', tcp ' + self.tcp : '') +
        (self.quic ? ', quic ' + self.quic : '');
      self.cls = '';
      if (!self.routable) {
        var invalid = ep.Scope === 'invalid';
        self.cls = invalid ? 'nl-invalid' : 'nl-nonroutable';
        self.badge = ep.Scope;
        self.badgeCls = invalid ? 'nl-invalid' : '';
        self.badgeTitle = invalid
          ? 'The record entry is not a valid ' + family + ' address'
          : 'Not reachable from the public internet (' + ep.Scope + ' address)';
      }
    }

    /* The bootnode talks to an address the record does not advertise; flag
       it in the column of the matching family */
    if (node.IP && !node.AddrAdvertised && (node.IP.indexOf(':') >= 0) === v6) {
      var contact = (v6 ? '[' + node.IP + ']' : node.IP) + ':' + node.Port;
      self.stray = 'The bootnode talks to this node at ' + contact +
        ', which its record does not advertise';
    }
  }

  function portText(v4, v6, field) {
    var a = v4.present ? v4[field] : 0;
    var b = v6.present ? v6[field] : 0;
    if (a && b && a !== b) return a + ' / ' + b;
    return (a || b) ? String(a || b) : '-';
  }

  function NodeViewModel(data) {
    var self = this;

    self.NodeID = data.NodeID || '';
    self.PeerID = data.PeerID || '';
    // Both layers identify nodes by peer ID. Every secp256k1 peer ID starts
    // with the same "16Uiu2HA" prefix, so the tail carries the information.
    self.ID = self.PeerID || self.NodeID;
    self.IDShort = shorten(self.ID, 6, 12);
    self.IDTitle = 'Node ID: ' + self.NodeID + '\nPeer ID: ' + self.PeerID;

    self.IsAlive = !!data.IsAlive;
    self.V4 = new EndpointViewModel(data.IP4, false, data);
    self.V6 = new EndpointViewModel(data.IP6, true, data);
    self.NonRoutable = !self.V4.routable || !self.V6.routable;

    self.TCPText = portText(self.V4, self.V6, 'tcp');
    self.TCPTitle = self.TCPText.indexOf('/') >= 0 ? 'tcp / tcp6' : null;
    self.TCPSort = self.V4.tcp || self.V6.tcp;
    self.QUICText = portText(self.V4, self.V6, 'quic');
    self.QUICTitle = self.QUICText.indexOf('/') >= 0 ? 'quic / quic6' : null;
    self.QUICSort = self.V4.quic || self.V6.quic;

    self.HasForkData = !!data.HasForkData;
    self.ForkDigest = data.ForkDigest || '';
    self.IsCurrentFork = !!data.IsCurrentFork;
    self.ForkText = self.HasForkData ? self.ForkDigest : '-';
    self.ForkClass = !self.HasForkData ? 'nl-none' : (self.IsCurrentFork ? 'text-success' : 'text-warning');
    self.ForkTitle = !self.HasForkData ? 'No fork data in the record'
      : (self.IsCurrentFork ? 'Current fork' : 'Not the current fork');

    /* Next fork: a block number or timestamp on the EL, an epoch on the CL */
    self.ForkNext = Number(data.ForkNext) || 0;
    self.NextText = '-';
    self.NextTitle = 'No upcoming fork announced';
    self.NextTimer = null;
    if (self.ForkNext > 0 && layer === 'el') {
      /* Same heuristic as the fork ID spec: values this large are times */
      if (self.ForkNext >= 1000000000) {
        self.NextTimer = self.ForkNext;
        self.NextText = formatAge(self.ForkNext);
        self.NextTitle = 'Next fork at ' + formatDate(self.ForkNext) + ' (time ' + self.ForkNext + ')';
      } else {
        self.NextText = '#' + self.ForkNext;
        self.NextTitle = 'Next fork at block ' + self.ForkNext;
      }
    } else if (self.ForkNext > 0) {
      self.NextText = 'ep ' + self.ForkNext;
      self.NextTitle = 'Next fork at epoch ' + self.ForkNext +
        (data.NextForkVersion ? ', fork version ' + data.NextForkVersion : '') +
        (data.NextForkDigest ? ', next fork digest ' + data.NextForkDigest : '');
    } else if (data.NextForkDigest) {
      self.NextTitle = 'Next fork digest ' + data.NextForkDigest;
    }

    self.Caps = data.Caps || [];
    self.CapsText = self.Caps.length ? self.Caps.join(' ') : '-';
    self.HasV4 = !!data.HasV4;
    self.HasV5 = !!data.HasV5;
    self.ProtocolSupport = data.ProtocolSupport || '';

    self.HasAttnets = !!data.HasAttnets;
    self.Attnets = data.Attnets || 0;
    self.AttText = self.HasAttnets ? String(self.Attnets) : '-';
    self.AttTitle = self.HasAttnets ? self.Attnets + ' of 64 attestation subnets' : null;
    self.HasSyncnets = !!data.HasSyncnets;
    self.Syncnets = data.Syncnets || 0;
    self.SyncText = self.HasSyncnets ? String(self.Syncnets) : '-';
    self.SyncTitle = self.HasSyncnets ? self.Syncnets + ' of 4 sync committee subnets' : null;
    self.HasCGC = !!data.HasCGC;
    self.CGC = data.CGC || 0;
    self.CGCText = self.HasCGC ? String(self.CGC) : '-';

    self.Client = data.Client || '';
    self.ClientText = self.Client || '-';

    self.ENR = data.ENR || '';
    self.Enode = data.Enode || '';
    self.ENRSeq = data.ENRSeq;
    self.SeqTitle = 'Record entries: ' + (data.ENRKeys || []).join(', ');

    self.FirstSeenTimestamp = toTimestamp(data.FirstSeen);
    self.LastSeenTimestamp = toTimestamp(data.LastSeen);
    self.FirstText = formatAge(self.FirstSeenTimestamp);
    self.FirstTitle = 'First seen ' + formatDate(self.FirstSeenTimestamp);
    self.LastText = formatAge(self.LastSeenTimestamp);
    self.LastTitle = 'Last seen ' + formatDate(self.LastSeenTimestamp);

    self.SuccessCount = data.SuccessCount || 0;
    self.FailureCount = data.FailureCount || 0;
    self.AvgRTT = data.AvgRTT || 0;
    self.AvgRTTFormatted = self.AvgRTT > 0 ? Math.round(self.AvgRTT / 1000000) + 'ms' : '-';
    self.Score = Number(data.Score) || 0;
    self.ScoreFormatted = self.Score.toFixed(2);
    self.ScoreClass = self.Score > 0.5 ? 'text-success' : (self.Score > 0.2 ? 'text-warning' : 'text-danger');

    /* Everything the text filter matches against */
    self.Haystack = [
      self.NodeID, self.PeerID, self.ENR, self.Enode,
      self.V4.address, self.V4.name, self.V4.scope,
      self.V6.address, self.V6.name, self.V6.scope,
      data.IP, data.Name,
      self.ForkDigest, data.NextForkVersion, data.NextForkDigest,
      self.CapsText, self.ProtocolSupport, self.Client,
      self.IsAlive ? 'alive' : 'dead'
    ].join(' ').toLowerCase();
  }

  /* Filter + sort a NodeViewModel array; registers Knockout dependencies so
     computeds using it re-evaluate when the sort or a filter changes */
  function transform(nodes) {
    var f = filter();
    var key = sortKey();
    var dir = sortDir();
    var terms = search().toLowerCase().split(/\s+/).filter(Boolean);
    var out = nodes;
    if (f === 'alive') {
      out = out.filter(function (n) { return n.IsAlive; });
    } else if (f === 'dead') {
      out = out.filter(function (n) { return !n.IsAlive; });
    } else if (f === 'ipv6') {
      out = out.filter(function (n) { return n.V6.present; });
    } else if (f === 'nonroutable') {
      out = out.filter(function (n) { return n.NonRoutable; });
    }
    if (terms.length) {
      out = out.filter(function (n) {
        return terms.every(function (term) { return n.Haystack.indexOf(term) >= 0; });
      });
    }
    if (key && getters[key]) {
      var get = getters[key];
      out = out.slice().sort(function (a, b) {
        var x = get(a);
        var y = get(b);
        if (x === null || y === null) return (x === null) - (y === null);
        return compare(x, y) * dir;
      });
    }
    return out;
  }

  function PageViewModel(url) {
    var self = this;

    function wrap(data) {
      return {
        TotalNodes: data.TotalNodes || 0,
        ActiveNodes: data.ActiveNodes || 0,
        InactiveNodes: data.InactiveNodes || 0,
        AliveNodes: data.AliveNodes || 0,
        DeadNodes: data.DeadNodes || 0,
        IPv6Nodes: data.IPv6Nodes || 0,
        NonRoutableNodes: data.NonRoutableNodes || 0,
        CurrentForkDigest: data.CurrentForkDigest || '',
        Nodes: (data.Nodes || []).map(function (node) { return new NodeViewModel(node); })
      };
    }

    self.nodesData = ko.observable(wrap({}));
    self.loadData = function (data) { self.nodesData(wrap(data)); };

    self.visibleNodes = ko.computed(function () {
      return transform(self.nodesData().Nodes);
    });

    self.shownText = ko.computed(function () {
      var total = self.nodesData().Nodes.length;
      var shown = self.visibleNodes().length;
      return shown === total ? total + ' nodes' : shown + ' of ' + total + ' nodes';
    });

    self.emptyText = ko.computed(function () {
      return self.nodesData().Nodes.length === 0
        ? 'No nodes in the routing table yet.'
        : 'No nodes match the current filter.';
    });

    self.refresh = function () {
      fetch(url)
        .then(function (response) {
          if (!response.ok) throw new Error('Network response was not ok');
          return response.json();
        })
        .then(self.loadData)
        .catch(function (error) {
          console.error('Failed to refresh nodes:', error);
        });
    };
  }

  /* ---------- page wiring ---------- */

  function updateIndicators() {
    if (table) {
      Array.prototype.forEach.call(table.querySelectorAll('th[data-sort]'), function (th) {
        th.classList.remove('sort-asc', 'sort-desc');
        if (th.getAttribute('data-sort') === sortKey()) {
          th.classList.add(sortDir() === 1 ? 'sort-asc' : 'sort-desc');
        }
      });
    }
    if (filterBar) {
      Array.prototype.forEach.call(filterBar.querySelectorAll('[data-filter]'), function (el) {
        var f = el.getAttribute('data-filter');
        el.classList.toggle('active', f === filter() && f !== 'all');
      });
    }
  }

  function setSort(key) {
    if (sortKey() === key) {
      sortDir(-sortDir());
    } else {
      sortDir(1);
      sortKey(key);
    }
    updateIndicators();
  }

  function setFilter(f) {
    filter(filter() === f ? 'all' : f);
    updateIndicators();
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    /* Fallback for plain-http deployments, where the clipboard API is absent */
    return new Promise(function (resolve, reject) {
      var textArea = document.createElement('textarea');
      textArea.value = text;
      textArea.style.position = 'fixed';
      textArea.style.opacity = '0';
      document.body.appendChild(textArea);
      textArea.select();
      try {
        if (document.execCommand('copy')) resolve(); else reject(new Error('copy rejected'));
      } catch (err) {
        reject(err);
      } finally {
        document.body.removeChild(textArea);
      }
    });
  }

  function onCopyClick(e) {
    var el = e.target.closest('[data-copy]');
    if (!el) return;
    e.preventDefault();
    copyText(el.getAttribute('data-copy')).then(function () {
      // Put back whichever icon the control had: copy buttons differ per value.
      // Remembered on the element, so a click during the tick does not take
      // the tick for the original.
      var icon = el.getAttribute('data-nl-icon');
      if (!icon) {
        icon = 'fa-copy';
        for (var i = 0; i < el.classList.length; i++) {
          var cls = el.classList[i];
          if (cls.indexOf('fa-') === 0 && cls !== 'fa-check') icon = cls;
        }
        el.setAttribute('data-nl-icon', icon);
      }
      clearTimeout(el.nlCopyTimer);
      el.classList.remove(icon);
      el.classList.add('fa-check', 'nl-copied');
      el.nlCopyTimer = setTimeout(function () {
        el.classList.remove('fa-check', 'nl-copied');
        el.classList.add(icon);
      }, 1200);
    }).catch(function (err) {
      console.error('Failed to copy:', err);
    });
  }

  /* Relative times tick without re-rendering the rows */
  function updateTimes(container) {
    Array.prototype.forEach.call(container.querySelectorAll('[data-nl-time]'), function (el) {
      var value = formatAge(parseInt(el.getAttribute('data-nl-time'), 10) || 0);
      if (el.textContent !== value) el.textContent = value;
    });
  }

  /* opts: { layer: 'el'|'cl', url, container, data } */
  function start(opts) {
    var container = opts.container;
    layer = opts.layer;
    table = container.querySelector('table');
    filterBar = container.querySelector('.node-summary');

    Array.prototype.forEach.call(container.querySelectorAll('[data-bs-toggle="popover"]'), function (el) {
      new bootstrap.Popover(el);
    });

    table.tHead.addEventListener('click', function (e) {
      var th = e.target.closest('th[data-sort]');
      if (th) setSort(th.getAttribute('data-sort'));
    });
    filterBar.addEventListener('click', function (e) {
      var el = e.target.closest('[data-filter]');
      if (el) setFilter(el.getAttribute('data-filter'));
    });
    var searchInput = container.querySelector('.nl-search');
    if (searchInput) {
      searchInput.addEventListener('input', function () { search(searchInput.value.trim()); });
      /* Browsers restore the field on back/reload; keep the filter in step */
      search(searchInput.value.trim());
    }
    container.addEventListener('click', onCopyClick);

    var viewModel = new PageViewModel(opts.url);
    viewModel.loadData(opts.data || {});
    ko.applyBindings(viewModel, container);
    Array.prototype.forEach.call(container.querySelectorAll('.nl-unbound'), function (el) {
      el.classList.remove('nl-unbound');
    });

    setInterval(function () { updateTimes(container); }, 1000);
    setInterval(viewModel.refresh, REFRESH_INTERVAL);

    return viewModel;
  }

  return {
    start: start,
    transform: transform
  };
})();
