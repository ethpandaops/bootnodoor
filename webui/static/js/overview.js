/* View model for the overview page. Must be loaded after knockout.min.js.

   The page embeds the overview data as JSON; start() binds it right away and
   refreshes it over AJAX. build() turns that data into plain descriptions of
   what to show (rows, tiles, bars); sync() then updates the bound objects in
   place, so a refresh changes text nodes only: nothing is re-created, hover
   and <details> state survive and the layout does not move. */
window.Overview = (function () {
  var REFRESH_INTERVAL = 10000;
  var DASH = '\u2013';

  /* ---------- formatting ---------- */

  function num(value) {
    if (value === null || value === undefined) return DASH;
    return Number(value).toLocaleString('en-US');
  }

  function pct(part, whole) {
    if (!whole) return DASH;
    return (part / whole * 100).toFixed(1) + '%';
  }

  function withPct(part, whole) {
    return whole ? num(part) + ' (' + pct(part, whole) + ')' : num(part);
  }

  function bytes(value) {
    var units = ['B', 'kB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (value >= 1000 && i < units.length - 1) { value /= 1000; i++; }
    return (i === 0 ? value : value.toFixed(value < 10 ? 2 : 1)) + ' ' + units[i];
  }

  /* Per-second rate shown per minute, which reads better for a bootnode that
     sees a handful of requests a second at most */
  function perMin(rate) {
    if (rate === null || rate === undefined) return DASH;
    var v = rate * 60;
    return (v >= 100 ? Math.round(v).toLocaleString('en-US') : v.toFixed(1)) + ' /min';
  }

  function perSec(rate) {
    if (rate === null || rate === undefined) return DASH;
    return (rate >= 100 ? Math.round(rate).toLocaleString('en-US') : rate.toFixed(1)) + ' /s';
  }

  function duration(seconds) {
    seconds = Math.max(0, Math.floor(seconds));
    var d = Math.floor(seconds / 86400);
    var h = Math.floor(seconds % 86400 / 3600);
    var m = Math.floor(seconds % 3600 / 60);
    var s = seconds % 60;
    if (d > 0) return d + 'd ' + h + 'h ' + m + 'm';
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm ' + s + 's';
    return s + 's';
  }

  /* Go durations arrive as nanoseconds */
  function goDuration(ns) {
    var s = ns / 1e9;
    if (s >= 86400 && s % 86400 === 0) return s / 86400 + 'd';
    if (s >= 3600 && s % 3600 === 0) return s / 3600 + 'h';
    if (s >= 60 && s % 60 === 0) return s / 60 + 'm';
    return s + 's';
  }

  function date(timestamp) {
    if (!timestamp) return DASH;
    // toISOString throws outside the Date range
    if (isNaN(new Date(timestamp * 1000).getTime())) return 'out of range';
    return new Date(timestamp * 1000).toISOString().replace('T', ' ').replace(/:\d\d\.\d+Z$/, ' UTC');
  }

  function relative(timestamp, now) {
    var diff = timestamp - now;
    var text = duration(Math.abs(diff));
    return diff >= 0 ? 'in ' + text : text + ' ago';
  }

  function endpoint(ep) {
    if (!ep) return 'not advertised';
    return (ep.IP.indexOf(':') >= 0 ? '[' + ep.IP + ']' : ep.IP) + ':' + ep.UDP;
  }

  /* ---------- descriptions ---------- */

  /* A row: label, optional tooltip, one or more value cells. A cell is a
     string or { t: text, cls: class, tip: tooltip }. */
  function row(key, label, tip, cells, opts) {
    if (!Array.isArray(cells)) cells = [cells];
    return {
      key: key,
      label: label,
      tip: tip || '',
      sub: !!(opts && opts.sub),
      cells: cells.map(function (c) {
        return (c !== null && typeof c === 'object') ? { t: c.t, cls: c.cls || '', tip: c.tip || '' } : { t: String(c), cls: '', tip: '' };
      })
    };
  }

  function warnIf(value, bad) {
    return { t: num(value), cls: bad ? 'ov-warn' : '' };
  }

  function badIf(value, bad) {
    return { t: num(value), cls: bad ? 'ov-bad' : '' };
  }

  var BAD_REASONS = {
    not_el: ['Not an EL node', 'Record has no eth entry: a consensus node, or a node of another network, found while looking for execution nodes.'],
    not_cl: ['Not a CL node', 'Record has no eth2 entry: an execution node, or a node of another network, found while looking for consensus nodes.'],
    invalid_fork_id: ['Wrong EL fork ID', 'Record has an eth entry whose fork ID is incompatible with this chain.'],
    invalid_fork_digest: ['Wrong CL fork digest', 'Record has an eth2 entry whose fork digest is not one of this network.']
  };

  function buildChips(d) {
    var c = d.Config;
    var chips = [];
    if (d.NetworkName) chips.push({ key: 'net', k: 'network', v: d.NetworkName, tip: 'CONFIG_NAME of the consensus layer config' });
    chips.push({
      key: 'up', k: 'uptime', v: d.Running ? duration(d.Uptime) : 'not started',
      tip: d.Running ? 'Started ' + date(d.StartTime) + '. Counters on this page count from then.' : 'The discovery service has not been started.'
    });
    chips.push({
      key: 'layers', k: 'layers', v: [c.HasEL ? 'EL' : '', c.HasCL ? 'CL' : ''].filter(Boolean).join(' + '),
      tip: 'Layers this bootnode keeps a node table for'
    });
    chips.push({
      key: 'proto', k: 'protocols', v: [c.Discv5 ? 'discv5' : '', c.Discv4 ? 'discv4' : ''].filter(Boolean).join(' + '),
      tip: 'Discovery protocols enabled. discv4 serves the execution layer only.'
    });
    if (c.HasEL && c.HasCL) {
      chips.push({
        key: 'ident', k: 'identity', v: c.SeparateIdentities ? 'separate keys' : 'shared key',
        tip: c.SeparateIdentities ? 'EL and CL run under distinct node keys, so each has its own node ID and records.' : 'One node key serves both layers under a single node ID.'
      });
    }
    if (c.ServeAll) {
      chips.push({ key: 'all', k: 'mode', v: 'serve-all', tip: 'Layer classification and fork filtering are off: every discovered node is pooled and served to every requester.' });
    }
    chips.push({ key: 'ver', k: 'version', v: d.Version, tip: 'Build version' });
    return chips;
  }

  function buildIdentities(d) {
    return d.Identities.map(function (id) {
      var facts = [
        { key: 'node', label: 'Node ID', tip: 'keccak256 of the public key; the ID discovery distances are measured from', value: id.NodeID, copy: id.NodeID, cls: '' },
        { key: 'peer', label: 'Peer ID', tip: 'libp2p peer ID derived from the same key', value: id.PeerID, copy: id.PeerID, cls: '' }
      ];
      [['ip4', 'IPv4 endpoint', id.IP4], ['ip6', 'IPv6 endpoint', id.IP6]].forEach(function (f) {
        var ep = f[2];
        var note = '';
        if (ep && !ep.Routable) note = ' (' + ep.Scope + ')';
        facts.push({
          key: f[0], label: f[1],
          tip: 'Address and discovery (UDP) port advertised in the record' + (ep && !ep.Routable ? '. This address is not publicly routable, so peers outside this network cannot reach the bootnode on it.' : ''),
          value: endpoint(ep) + note, copy: ep ? endpoint(ep) : '',
          cls: !ep ? 'ov-muted' : (ep.Routable ? '' : 'ov-warn')
        });
      });
      if (id.ForkID) facts.push({ key: 'eth', label: 'Fork ID (eth)', tip: 'EL fork hash advertised in the record', value: id.ForkID, copy: id.ForkID, cls: '' });
      if (id.ForkDigest) facts.push({ key: 'eth2', label: 'Fork digest (eth2)', tip: 'CL fork digest advertised in the record', value: id.ForkDigest, copy: id.ForkDigest, cls: '' });
      facts.push({ key: 'seq', label: 'Record seq', tip: 'Sequence number of the live record; it increases whenever the record changes (fork transition, address update).', value: num(id.Seq), copy: '', cls: '' });
      facts.push({ key: 'keys', label: 'Record keys', tip: 'Entries of the live record', value: id.Keys.join(' '), copy: '', cls: '' });

      return {
        key: id.Layer || 'shared',
        title: id.Title,
        facts: facts,
        records: id.Records.map(function (r) {
          return { key: r.Label, label: r.Label, kind: r.Kind, hint: r.Hint, value: r.Value, path: r.Path };
        })
      };
    });
  }

  function buildTiles(d) {
    var tiles = [];
    var h = d.History;
    var span = 'last ' + Math.round((h.Requests ? h.Requests.length : 0) * h.Interval / 60) + ' min';

    d.Layers.forEach(function (l) {
      var p = l.Pool;
      var up = l.Layer.toUpperCase();
      tiles.push({
        key: 'pool-' + l.Layer, label: up + ' node pool',
        tip: 'Nodes in the in-memory ' + up + ' pool. Live nodes pass the liveness rule and are what FINDNODE responses are drawn from; the reserve is kept in the database and rotated in.',
        value: num(p.Active), cls: '',
        sub: num(p.Live) + ' live \u00b7 ' + num(l.Reserve) + ' in reserve',
        series: l.Layer === 'el' ? h.ELNodes : h.CLNodes, unit: ' nodes', chartLabel: 'pool size, ' + span
      });

      var stuck = p.Live > 0 && p.ServableV5 === 0 && d.Config.Discv5;
      tiles.push({
        key: 'serv-' + l.Layer, label: up + ' servable over discv5',
        tip: 'Live ' + up + ' nodes that a requester on the public internet can be given over discv5: flagged as speaking discv5 and advertising a publicly routable address. If this is 0 while the pool is populated, discv5 peers asking for ' + up + ' nodes get empty responses.',
        value: num(p.ServableV5), cls: stuck ? 'ov-bad' : '',
        sub: (stuck ? 'nothing to serve \u00b7 ' : '') + 'of ' + num(p.Live) + ' live' +
          (p.ServableV5LAN !== p.ServableV5 ? ' \u00b7 ' + num(p.ServableV5LAN) + ' to LAN peers' : '') +
          (l.Layer === 'el' && d.Config.Discv4 ? ' \u00b7 discv4: ' + num(p.ServableV4) : ''),
        series: null, unit: '', chartLabel: '',
        meter: p.Live ? p.ServableV5 / p.Live : 0
      });
    });

    var v5 = d.ServeV5 || {};
    var v4 = d.ServeV4 || {};
    var requests = (v5.Requests || 0) + (v4.Requests || 0);
    var answered = (v5.Answered || 0) + (v4.Answered || 0);
    var returned = (v5.NodesReturned || 0) + (v4.NodesReturned || 0);

    tiles.push({
      key: 'req', label: 'FINDNODE requests',
      tip: 'Node lookups answered from the tables, discv5 and discv4 together, averaged over the last minute. Excludes discv5 requests for the bootnode\u2019s own record.',
      value: perMin(d.Rates.Requests1m), cls: '',
      sub: '5 min: ' + perMin(d.Rates.Requests5m) + ' \u00b7 ' + num(requests) + ' total',
      series: (h.Requests || []).map(function (v) { return v * 60; }), unit: ' /min', chartLabel: 'requests per minute, ' + span
    });
    tiles.push({
      key: 'ret', label: 'Nodes returned',
      tip: 'Node records put into NODES / NEIGHBORS responses, averaged over the last minute.',
      value: perMin(d.Rates.Nodes1m), cls: '',
      sub: (answered ? (returned / answered).toFixed(1) + ' per answered request' : 'no answered request yet') + ' \u00b7 ' + num(returned) + ' total',
      series: (h.NodesReturned || []).map(function (v) { return v * 60; }), unit: ' /min', chartLabel: 'nodes per minute, ' + span
    });
    if (d.Config.Discv5) {
      var s = d.Sessions;
      tiles.push({
        key: 'sess', label: 'discv5 sessions',
        tip: 'Sessions in the session cache against its capacity (--max-sessions per identity). A full cache evicts the least recently used session, forcing that peer to handshake again.',
        value: num(s.Cached), cls: s.Limit && s.Cached >= s.Limit ? 'ov-warn' : '',
        sub: 'of ' + num(s.Limit) + ' \u00b7 ' + pct(s.Cached, s.Limit) + ' used',
        series: h.Sessions, unit: ' sessions', chartLabel: 'cached sessions, ' + span
      });
    }
    tiles.push({
      key: 'pkt', label: 'Packets received',
      tip: 'UDP packets received on the discovery socket(s), averaged over the last minute.',
      value: perSec(d.Rates.PacketsIn), cls: '',
      sub: 'sent: ' + perSec(d.Rates.PacketsOut) + ' \u00b7 ' + bytes(d.Traffic.BytesReceived) + ' in / ' + bytes(d.Traffic.BytesSent) + ' out',
      series: h.PacketsIn, unit: ' /s', chartLabel: 'packets per second, ' + span
    });
    return tiles;
  }

  function buildLayer(l, d) {
    var p = l.Pool;
    var c = d.Config;
    var el = l.Layer === 'el';
    var up = l.Layer.toUpperCase();
    var now = d.ServerTime;

    var chain = [];
    if (l.ChainID) chain.push(row('chain', 'Chain ID', '', l.ChainID));
    chain.push(row('fork', 'Current fork', 'Fork active now according to the configured schedule', l.CurrentFork || DASH));
    chain.push(row('id', el ? 'Fork ID' : 'Fork digest', 'What this bootnode advertises and scores peers against', { t: l.CurrentID || DASH, cls: 'ov-mono' }));
    var next = (l.Schedule || []).filter(function (f) { return f.Next; })[0];
    chain.push(row('next', 'Next fork', 'Next scheduled fork after the current one',
      next ? { t: next.Name + (next.Time ? ' \u00b7 ' + relative(next.Time, now) : ' \u00b7 ' + next.Activation), tip: next.Time ? date(next.Time) + ' (' + next.Activation + ')' : '' } : 'none scheduled'));
    if (!el && l.GenesisTime) chain.push(row('epoch', 'Current epoch', '', num(l.CurrentEpoch)));
    if (l.GenesisTime) chain.push(row('gen', 'Genesis', '', { t: date(l.GenesisTime), tip: 'unix ' + l.GenesisTime }));
    if (!el && l.GracePeriod) {
      chain.push(row('grace', 'Digest grace period', 'How long the previous fork digest keeps being accepted after a fork', l.GracePeriod));
      (l.OldDigests || []).forEach(function (o) {
        chain.push(row('old-' + o.Digest, 'Previous digest', 'Still accepted until its grace period ends', { t: o.Digest + ' \u00b7 ' + duration(o.Remaining) + ' left', cls: 'ov-mono' }, { sub: true }));
      });
    }

    var pool = [
      row('active', 'Active pool', 'Nodes held in memory, of the configured capacity (--max-active-nodes). Only pool nodes are pinged and served.', num(p.Active) + ' / ' + num(l.MaxActive)),
      row('live', 'Live', 'Pool nodes heard from within ' + goDuration(c.MaxNodeAge) + ' with fewer than ' + c.MaxFailures + ' consecutive unanswered pings. FINDNODE responses are drawn from these only.', withPct(p.Live, p.Active), { sub: true }),
      row('dead', 'Not live', 'Pool nodes failing the liveness rule; they are no longer served and are pruned on the next liveness check.', warnIf(p.Active - p.Live, p.Active > 0 && p.Live === 0), { sub: true }),
      row('recent', 'Heard from in last 5 min', 'Pool nodes that sent this bootnode a packet within the last 5 minutes. This is the \u201cAlive\u201d status on the node list.', withPct(p.RecentlySeen, p.Active), { sub: true }),
      row('reserve', 'Reserve (database)', 'Nodes persisted in the database but not in the active pool; they are rotated in as pool slots free up.', num(l.Reserve)),
      row('ips', 'Distinct IPs in pool', 'Distinct addresses among pool nodes; at most ' + c.MaxNodesPerIP + ' nodes per address are admitted.', num(l.UniqueIPs)),
      row('pruned', 'Pruned as dead', 'Pool nodes removed for failing the liveness rule, since start', num(l.DeadRemoved)),
      row('iplimit', 'Per-IP limit hits', 'Nodes refused or evicted because their address already holds ' + c.MaxNodesPerIP + ' pool nodes, since start', num(l.IPLimitRejected))
    ];

    var serve = [];
    if (c.Discv5) {
      serve.push(row('sv5', 'Servable over discv5', 'Live nodes a requester on the public internet can be given over discv5: flagged discv5 and advertising a publicly routable address.',
        badIf(p.ServableV5, p.Live > 0 && p.ServableV5 === 0)));
      serve.push(row('sv5lan', 'to LAN requesters', 'The same for a requester on a private network, which is also given non-routable nodes.', num(p.ServableV5LAN), { sub: true }));
      serve.push(row('v5', 'Flagged discv5', 'Live nodes known to speak discv5. A node loses the flag when a protocol-support probe gets no discv5 answer, and is then not returned to discv5 requesters.',
        warnIf(p.SpeaksV5, p.Live > 0 && p.SpeaksV5 < p.Live), { sub: true }));
    }
    if (el && c.Discv4) {
      serve.push(row('sv4', 'Servable over discv4', 'Live nodes a requester on the public internet can be given over discv4: flagged discv4 and advertising a publicly routable address.',
        warnIf(p.ServableV4, p.Live > 0 && p.ServableV4 === 0)));
      serve.push(row('sv4lan', 'to LAN requesters', 'The same for a requester on a private network.', num(p.ServableV4LAN), { sub: true }));
      serve.push(row('v4', 'Flagged discv4', 'Live nodes known to speak discv4', num(p.SpeaksV4), { sub: true }));
    }
    serve.push(row('rt', 'Routable address', 'Live nodes advertising at least one publicly routable address', num(p.Routable)));
    serve.push(row('nrt', 'Non-routable only', 'Live nodes advertising only private, loopback or link-local addresses. They are withheld from requesters on the public internet.', warnIf(p.NonRoutable, p.NonRoutable > 0)));
    serve.push(row('noaddr', 'No address', 'Live nodes whose record carries no IP address; never returned.', warnIf(p.NoAddress, p.NoAddress > 0)));

    var lk = l.Lookups;
    var running = Math.max(0, lk.LookupsStarted - lk.LookupsCompleted - lk.LookupsFailed - lk.LookupsTimedOut);
    var lookups = [
      row('started', 'Lookups started', 'Random walks through the network to find new ' + up + ' nodes, one every 30 seconds', num(lk.LookupsStarted)),
      row('done', 'Completed', '', num(lk.LookupsCompleted), { sub: true }),
      row('timeout', 'Timed out', 'Lookups that hit the 30 second limit before finishing; their findings are discarded.', warnIf(lk.LookupsTimedOut, lk.LookupsTimedOut > lk.LookupsCompleted), { sub: true }),
      row('failed', 'No node to ask', 'Lookups abandoned because the pool was empty', warnIf(lk.LookupsFailed, lk.LookupsFailed > 0 && lk.LookupsCompleted === 0), { sub: true }),
      row('running', 'Running', '', num(running), { sub: true }),
      row('queries', 'FINDNODE queries sent', 'Queries sent to pool nodes during lookups, over discv5 / discv4', num(lk.LookupsV5) + ' / ' + num(lk.LookupsV4)),
      row('found', 'Records offered', 'Records a completed lookup offered for admission: nodes not in the pool, plus known nodes relayed with a newer record', num(lk.NodesDiscovered)),
      row('acc', 'Admitted', '', withPct(lk.NodesAccepted, lk.NodesDiscovered), { sub: true }),
      row('rlayer', 'Other layer', 'Record does not belong to this layer (no ' + (el ? 'eth' : 'eth2') + ' entry). Expected in volume: both layers share one discovery network.', num(lk.RejectedLayer), { sub: true }),
      row('rfork', 'Wrong fork', 'Record is of this layer but on an incompatible fork: another network, or a node that missed a fork.', num(lk.RejectedFilter), { sub: true }),
      row('rpool', 'Declined by pool', 'Record passed validation but the pool did not take it (capacity or per-IP limit).', num(lk.RejectedPool), { sub: true })
    ];

    var a = l.Admission;
    var lv = l.Liveness;
    var admission = [
      row('pinged', 'Liveness pings', 'Pool nodes pinged by the liveness check (10 random nodes every ' + goDuration(c.PingInterval) + ')', num(lv.Pinged)),
      row('ponged', 'Answered', 'Pings answered over either protocol. Unanswered pings include nodes whose advertised endpoint is not reachable from here.', withPct(lv.Answered, lv.Pinged), { sub: true }),
      row('checks', 'Fork filter checks', 'Admission decisions on records carrying this layer\u2019s fork field. Counts checks, not nodes: a node is re-checked on every handshake, record update and rediscovery.', num(a.Checks)),
      row('accepted', 'Accepted', '', withPct(a.Accepted, a.Checks), { sub: true })
    ];
    if (!el) {
      admission.push(row('old', 'on previous digest', 'Accepted on the previous fork digest, inside its grace period', num(a.AcceptedOld), { sub: true }));
      admission.push(row('hist', 'on older digest', 'Accepted on an older digest of this network; such nodes are pooled and pinged so that they update their record.', num(a.AcceptedHistorical), { sub: true }));
    }
    admission.push(row('rejected', 'Rejected', el ? 'Fork ID incompatible with this chain' : 'Fork digest not of this network, or an undecodable eth2 entry', num(a.Rejected), { sub: true }));

    var badTotal = (l.BadNodes || []).reduce(function (sum, b) { return sum + b.Count; }, 0);
    admission.push(row('bad', 'Nodes marked bad', 'Distinct nodes currently marked as not belonging to this layer, by reason. A mark is dropped when the node is later admitted, or after 7 days.', num(badTotal)));
    (l.BadNodes || []).forEach(function (b) {
      var known = BAD_REASONS[b.Label] || [b.Label || 'unspecified', ''];
      admission.push(row('bad-' + b.Label, known[0], known[1], num(b.Count), { sub: true }));
    });

    var store = [
      row('queue', 'Write queue', 'Node updates waiting to be written to the database', warnIf(l.QueueSize, l.QueueSize > 5000)),
      row('written', 'Updates written', 'Node updates flushed to the database since start', num(l.ProcessedUpdates)),
      row('merged', 'Updates coalesced', 'Updates folded into one already waiting in the queue, saving a write', num(l.MergedUpdates)),
      row('dropped', 'Updates dropped', 'Updates discarded because the queue was full', badIf(l.FailedUpdates, l.FailedUpdates > 0))
    ];

    var family = [
      { key: 'v4', label: 'IPv4 only', count: p.IPv4Only, slot: 1 },
      { key: 'dual', label: 'IPv4 + IPv6', count: p.DualStack, slot: 2 },
      { key: 'v6', label: 'IPv6 only', count: p.IPv6Only, slot: 3 }
    ];
    var familyTotal = p.IPv4Only + p.DualStack + p.IPv6Only;
    family.forEach(function (f) {
      f.width = familyTotal ? (f.count / familyTotal * 100).toFixed(2) + '%' : '0%';
      f.text = num(f.count);
      f.tip = f.label + ': ' + num(f.count) + ' of ' + num(familyTotal) + ' live nodes with an address';
    });

    function bars(items, labeler) {
      var max = (items || []).reduce(function (m, i) { return Math.max(m, i.Count); }, 0);
      return (items || []).map(function (i) {
        var info = labeler ? labeler(i) : { label: i.Label, tip: '' };
        return {
          key: i.Label, label: info.label, tip: info.tip, mark: info.mark || '',
          text: num(i.Count), width: max ? (i.Count / max * 100).toFixed(2) + '%' : '0%'
        };
      });
    }

    return {
      key: l.Layer,
      name: l.Name,
      nodesUrl: '/' + l.Layer + '-nodes',
      verdict: layerVerdict(l, d),
      funnel: layerFunnel(l, d),
      sections: [
        { key: 'chain', title: 'Chain', head: null, rows: chain },
        { key: 'pool', title: 'Node pool', head: null, rows: pool },
        { key: 'serve', title: 'What requesters can be given', head: null, rows: serve },
        { key: 'lookups', title: 'Discovery lookups', head: null, rows: lookups },
        { key: 'admission', title: 'Liveness and admission', head: null, rows: admission },
        { key: 'store', title: 'Node database', head: null, rows: store }
      ],
      family: family,
      clients: bars(l.Clients),
      clientsEmpty: !(l.Clients && l.Clients.length),
      forks: bars(l.Forks, function (i) {
        if (i.Label === 'none') return { label: 'no fork field', tip: 'Pool nodes whose record carries no ' + (el ? 'eth' : 'eth2') + ' entry' };
        return { label: i.Label, mark: i.Current ? 'ours' : '', tip: i.Current ? 'The fork this bootnode is on' : 'A different fork than this bootnode\u2019s' };
      }),
      schedule: (l.Schedule || []).map(function (f) {
        return {
          key: f.Digest + f.Activation, name: f.Name, digest: f.Digest, activation: f.Activation,
          when: f.Time ? date(f.Time) : '', state: f.Current ? 'current' : (f.Next ? 'next' : ''),
          rel: f.Time && f.Next ? relative(f.Time, now) : ''
        };
      }),
      scheduleTitle: 'Fork schedule (' + (l.Schedule || []).length + ')'
    };
  }

  /* The one-line reading of a layer's pool: can this bootnode hand out peers
     for it, and if not, what stands in the way. */
  function layerVerdict(l, d) {
    var p = l.Pool;
    var up = l.Layer.toUpperCase();
    var v5 = d.Config.Discv5;
    var servable = v5 ? p.ServableV5 : p.ServableV4;
    var proto = v5 ? 'discv5' : 'discv4';
    var speaks = v5 ? p.SpeaksV5 : p.SpeaksV4;

    if (!p.Active) {
      return { level: 'idle', label: 'Empty', text: 'No ' + up + ' node has made contact yet.' };
    }
    if (!p.Live) {
      return { level: 'bad', label: 'No live nodes', text: 'None of the ' + num(p.Active) + ' pool nodes has been heard from recently.' };
    }
    if (!servable) {
      var why = !p.Routable ? 'none advertises a publicly routable address'
        : !speaks ? 'none is flagged as speaking ' + proto
        : 'no node is both routable and flagged as speaking ' + proto;
      return { level: 'bad', label: 'Nothing to serve', text: num(p.Live) + ' live nodes, but ' + why + ', so requesters get empty answers.' };
    }

    var held = [];
    if (p.Live - p.Routable > 0) held.push(num(p.Live - p.Routable) + ' without a routable address');
    if (p.Live - speaks > 0) held.push(num(p.Live - speaks) + ' not speaking ' + proto);
    var share = num(servable) + ' of ' + num(p.Live) + ' live nodes can be handed to requesters';

    if (servable * 2 < p.Live) {
      return { level: 'warn', label: 'Degraded', text: 'Only ' + share + (held.length ? ' (' + held.join(', ') + ').' : '.') };
    }
    if (p.Live * 2 < p.Active) {
      return { level: 'warn', label: 'Many nodes silent', text: 'Only ' + num(p.Live) + ' of ' + num(p.Active) + ' pool nodes are live; ' + share + '.' };
    }
    return { level: 'ok', label: 'Healthy', text: share + (held.length ? ' (' + held.join(', ') + ').' : '.') };
  }

  /* Pool nodes narrowed down to what a requester can actually be given. */
  function layerFunnel(l, d) {
    var p = l.Pool;
    var v5 = d.Config.Discv5;
    var steps = [
      { key: 'pool', label: 'In pool', count: p.Active, tip: 'Nodes in the in-memory pool' },
      { key: 'live', label: 'Live', count: p.Live, tip: 'Pass the liveness rule; responses are drawn from these' },
      { key: 'route', label: 'Routable address', count: p.Routable, tip: 'Live nodes advertising a publicly routable address in either family' }
    ];
    if (v5) {
      steps.push({ key: 'v5', label: 'Speak discv5', count: p.SpeaksV5, tip: 'Live nodes flagged as speaking discv5' });
      steps.push({ key: 'sv5', label: 'Servable (discv5)', count: p.ServableV5, tip: 'Live, routable and speaking discv5: what a requester on the public internet is given' });
    }
    if (l.Layer === 'el' && d.Config.Discv4) {
      steps.push({ key: 'sv4', label: 'Servable (discv4)', count: p.ServableV4, tip: 'Live, routable and speaking discv4' });
    }
    return steps.map(function (step) {
      step.text = num(step.count);
      step.width = p.Active ? (step.count / p.Active * 100).toFixed(2) + '%' : '0%';
      step.cls = step.count === 0 && p.Live > 0 && step.key !== 'sv4' ? 'ov-bad' : '';
      return step;
    });
  }

  function serveTotals(d) {
    var total = { Requests: 0, Answered: 0, EmptyNoMatch: 0, EmptyWithheld: 0, RefusedLayer: 0 };
    [d.ServeV5, d.ServeV4].forEach(function (stats) {
      if (!stats) return;
      Object.keys(total).forEach(function (k) { total[k] += stats[k] || 0; });
    });
    return total;
  }

  /* How lookups ended, as shares of one bar. */
  function buildOutcome(d) {
    var t = serveTotals(d);
    var parts = [
      { key: 'ans', label: 'Answered with nodes', count: t.Answered, slot: 'ov-slot-ok', tip: 'Responses carrying at least one node' },
      { key: 'nomatch', label: 'Empty: no match', count: t.EmptyNoMatch, slot: 'ov-slot-idle', tip: 'No live node at the requested distances. Normal.' },
      { key: 'held', label: 'Empty: all withheld', count: t.EmptyWithheld, slot: 'ov-slot-bad', tip: 'Candidates existed but every one was withheld from this requester' },
      { key: 'refused', label: 'Refused: other chain', count: t.RefusedLayer, slot: 'ov-slot-warn', tip: 'Requester\u2019s record names a layer but fails its fork filter' }
    ];
    return parts.map(function (part) {
      part.text = t.Requests ? pct(part.count, t.Requests) : DASH;
      part.width = t.Requests ? (part.count / t.Requests * 100).toFixed(2) + '%' : '0%';
      return part;
    });
  }

  /* The short list of things worth knowing before reading any table. */
  function buildInsights(d, layers) {
    var out = layers.map(function (l) {
      return { key: 'layer-' + l.key, level: l.verdict.level, title: l.name + ': ' + l.verdict.label, text: l.verdict.text };
    });

    var t = serveTotals(d);
    if (!t.Requests) {
      out.push({ key: 'serve', level: 'idle', title: 'No lookups yet', text: 'No FINDNODE request has been answered from the tables since start.' });
    } else if (t.EmptyWithheld > 0 && t.EmptyWithheld >= t.Answered) {
      out.push({ key: 'serve', level: 'bad', title: 'Requesters leave empty-handed', text: pct(t.EmptyWithheld, t.Requests) + ' of lookups were answered empty because every candidate was withheld; only ' + pct(t.Answered, t.Requests) + ' carried nodes.' });
    } else if (!t.Answered) {
      // Nothing withheld, but nothing handed out either: no match at the
      // requested distances, or requesters from another chain.
      out.push({ key: 'serve', level: 'warn', title: 'No lookup returned nodes', text: num(t.Requests) + ' lookups since start: ' + num(t.EmptyNoMatch) + ' found no node at the requested distances, ' + num(t.RefusedLayer) + ' came from requesters on another chain.' });
    } else {
      out.push({ key: 'serve', level: 'ok', title: pct(t.Answered, t.Requests) + ' of lookups return nodes', text: num(t.Requests) + ' lookups since start, ' + perMin(d.Rates.Requests1m) + ' now' + (t.EmptyWithheld ? '; ' + pct(t.EmptyWithheld, t.Requests) + ' empty because withheld.' : '.') });
    }

    var sess = d.Sessions;
    if (d.Config.Discv5 && sess && sess.Limit) {
      if (sess.Cached >= sess.Limit) {
        out.push({ key: 'sess', level: 'warn', title: 'Session cache full', text: num(sess.Cached) + ' of ' + num(sess.Limit) + ' sessions cached; peers are evicted and must handshake again. Raise --max-sessions.' });
      } else {
        out.push({ key: 'sess', level: 'ok', title: 'Session cache ' + pct(sess.Cached, sess.Limit) + ' used', text: num(sess.Cached) + ' of ' + num(sess.Limit) + ' sessions cached.' });
      }
    }
    return out;
  }

  function buildPanels(d) {
    var c = d.Config;
    var panels = [];
    var v5 = d.ServeV5;
    var v4 = d.ServeV4;

    if (v5 || v4) {
      var head = [];
      if (v5) head.push('discv5');
      if (v4) head.push('discv4');
      var two = function (fn) {
        var cells = [];
        if (v5) cells.push(fn(v5, true));
        if (v4) cells.push(fn(v4, false));
        return cells;
      };
      var field = function (name) { return function (s) { return num(s[name]); }; };

      var serving = [];
      serving.push(row('recv', 'FINDNODE received', 'All FINDNODE packets. For discv5 this includes requests for the bootnode\u2019s own record (distance 0), which are not node lookups; for discv4 it includes requests refused for lack of an endpoint proof.',
        two(function (s, isV5) { return num(isV5 ? d.FindNodeV5Received : s.Requests + d.FindNodeV4Refused); })));
      serving.push(row('own', 'Own record / refused', 'discv5: requests for the bootnode\u2019s own record. discv4: requests dropped because the sender had not completed the endpoint proof (ping/pong).',
        two(function (s, isV5) { return num(isV5 ? Math.max(0, d.FindNodeV5Received - s.Requests) : d.FindNodeV4Refused); }), { sub: true }));
      serving.push(row('req', 'Node lookups', 'FINDNODE requests answered from the node tables. Each ends in exactly one of the four outcomes below.', two(field('Requests'))));
      serving.push(row('ans', 'Answered with nodes', 'Responses carrying at least one node', two(function (s) { return withPct(s.Answered, s.Requests); }), { sub: true }));
      serving.push(row('nomatch', 'Empty: no match', 'Empty responses because no live node sits at the requested distances. Normal: clients walk through distances that a small table does not populate.', two(function (s) { return withPct(s.EmptyNoMatch, s.Requests); }), { sub: true }));
      serving.push(row('withheld', 'Empty: all withheld', 'Empty responses although the tables offered nodes: every candidate was withheld (see below). A high share means peers are turned away while the tables are populated.',
        two(function (s) { return { t: withPct(s.EmptyWithheld, s.Requests), cls: s.EmptyWithheld > 0 && s.EmptyWithheld >= s.Answered ? 'ov-bad' : (s.EmptyWithheld > 0 ? 'ov-warn' : '') }; }), { sub: true }));
      serving.push(row('refused', 'Empty: other chain', 'discv5 only: the requester\u2019s record names a layer but passes neither fork filter, so it is on another chain and is given nothing.',
        two(function (s, isV5) { return isV5 ? withPct(s.RefusedLayer, s.Requests) : DASH; }), { sub: true }));
      if (c.HasEL && c.HasCL) {
        serving.push(row('fromel', 'Drew on EL table', 'Lookups answered from the EL table. A requester of unknown layer draws on both tables.', two(field('FromEL')), { sub: true }));
        serving.push(row('fromcl', 'Drew on CL table', 'Lookups answered from the CL table (discv5 only).', two(function (s, isV5) { return isV5 ? num(s.FromCL) : DASH; }), { sub: true }));
      }
      serving.push(row('cand', 'Candidate nodes', 'Nodes the tables offered for all lookups together, before filtering. Each is either returned or counted under one reason below.', two(field('Candidates'))));
      serving.push(row('ret', 'Returned', 'Node records put into NODES / NEIGHBORS responses', two(function (s) { return withPct(s.NodesReturned, s.Candidates); }), { sub: true }));
      serving.push(row('wproto', 'Withheld: protocol', 'Candidate is not flagged as speaking the requester\u2019s protocol', two(function (s) { return warnIf(s.WithheldProtocol, s.WithheldProtocol > s.NodesReturned); }), { sub: true }));
      serving.push(row('wlan', 'Withheld: non-routable', 'Requester is on the public internet and the candidate advertises no publicly routable address (LAN filter)', two(function (s) { return warnIf(s.WithheldNonRoutable, s.WithheldNonRoutable > s.NodesReturned); }), { sub: true }));
      serving.push(row('waddr', 'Withheld: no address', 'Candidate\u2019s record carries no IP address', two(field('WithheldNoAddress')), { sub: true }));
      serving.push(row('wdup', 'Duplicate', 'Candidate offered by both tables for one lookup and returned once', two(field('WithheldDuplicate')), { sub: true }));
      serving.push(row('wtrunc', 'Over response limit', 'discv5 responses carry at most 15 nodes; candidates beyond that are dropped', two(function (s, isV5) { return isV5 ? num(s.NodesTruncated) : DASH; }), { sub: true }));
      panels.push({ key: 'serving', title: 'Serving FINDNODE', note: 'since start', head: head, rows: serving });
    }

    if (c.Discv5) {
      var s = d.Sessions;
      var inbound = s.HandshakesInNew + s.HandshakesInReturning;
      panels.push({
        key: 'sessions', title: 'discv5 sessions and handshakes', note: 'since start', head: null, rows: [
          row('cached', 'Sessions cached', 'Sessions in the cache, of its capacity (--max-sessions per identity)', { t: num(s.Cached) + ' / ' + num(s.Limit), cls: s.Limit && s.Cached >= s.Limit ? 'ov-warn' : '' }),
          row('expired', 'Past lifetime', 'Cached sessions older than ' + goDuration(c.SessionLifetime) + ', removed at the next cleanup', num(s.Expired), { sub: true }),
          row('hsin', 'Handshakes completed, inbound', 'Peers that completed a handshake with this bootnode', num(inbound)),
          row('hsnew', 'New peers', 'Node IDs not seen in the current or previous 6 hour window', num(s.HandshakesInNew), { sub: true }),
          row('hsret', 'Returning peers', 'Node IDs that already completed a handshake in the current or previous 6 hour window. A high share of repeats from the same peers points at sessions being lost (cache too small, or a restart).', num(s.HandshakesInReturning), { sub: true }),
          row('hsout', 'Handshakes completed, outbound', 'Handshakes this bootnode initiated (pings, lookups) that the peer answered', num(s.HandshakesOut)),
          row('way', 'WHOAREYOU sent', 'Challenges sent to peers contacting us without a session, including repeats and challenges never answered', num(s.WhoareyouSent)),
          row('wayrate', 'Completed', 'Inbound handshakes per challenge sent', pct(inbound, s.WhoareyouSent), { sub: true }),
          row('pend', 'Pending now', 'Outgoing handshakes awaiting the peer / challenges awaiting the peer\u2019s handshake', num(s.PendingHandshakes) + ' / ' + num(s.PendingChallenges)),
          row('rej', 'Refused by per-IP limit', 'Pending handshakes or challenges refused because one address already had too many open', warnIf(s.Rejected, s.Rejected > 0)),
          row('evict', 'Evicted when full', 'Pending handshakes or challenges dropped to make room for newer ones', warnIf(s.Evicted, s.Evicted > 0)),
          row('reqs', 'Requests sent', 'PING and FINDNODE requests this bootnode sent over discv5. A request that could not be put on the wire (socket error, see network traffic) is neither answered nor timed out.', num(s.RequestsSent)),
          row('reqok', 'Answered', '', withPct(s.RequestsAnswered, s.RequestsSent), { sub: true }),
          row('reqto', 'Timed out', '', withPct(s.RequestsTimedOut, s.RequestsSent), { sub: true })
        ]
      });
    }

    var p = d.Ping;
    var ping = [
      row('sent', 'Nodes pinged', 'Liveness-check pings to pool nodes, both layers. Counts nodes, not packets: a node that does not answer over discv5 is retried over discv4 if it speaks it.', num(p.PingsSent)),
      row('ok', 'Answered', '', withPct(p.PongsReceived, p.PingsSent), { sub: true }),
      row('to', 'Unanswered', 'No answer over any protocol the node speaks. Includes nodes whose advertised endpoint cannot be reached from here.', withPct(p.PingTimeouts, p.PingsSent), { sub: true })
    ];
    if (c.Discv5) ping.push(row('v5', 'discv5 attempts', 'Ping attempts over discv5, and how many were answered', num(p.PingsV5) + ' \u00b7 ' + pct(p.PongsV5, p.PingsV5) + ' answered'));
    if (c.Discv4) ping.push(row('v4', 'discv4 attempts', 'Ping attempts over discv4 (nodes without discv5, and fallbacks after an unanswered discv5 ping), and how many were answered', num(p.PingsV4) + ' \u00b7 ' + pct(p.PongsV4, p.PingsV4) + ' answered'));
    ping.push(row('rtt', 'Average round trip', 'Mean time from ping to answer over all answered pings since start', p.PongsReceived ? d.AvgRTTMs.toFixed(1) + ' ms' : DASH));
    d.Layers.forEach(function (l) {
      ping.push(row('layer-' + l.Layer, l.Layer.toUpperCase() + ' nodes', 'Pings to ' + l.Name.toLowerCase() + ' pool nodes, and how many were answered', num(l.Liveness.Pinged) + ' \u00b7 ' + pct(l.Liveness.Answered, l.Liveness.Pinged) + ' answered'));
    });
    panels.push({ key: 'ping', title: 'Liveness pings', note: 'since start', head: null, rows: ping });

    var t = d.Traffic;
    var traffic = [
      row('in', 'Packets received', 'UDP packets received on the discovery socket(s), all protocols', num(t.PacketsReceived)),
      row('out', 'Packets sent', '', num(t.PacketsSent)),
      row('bytes', 'Data in / out', '', bytes(t.BytesReceived) + ' / ' + bytes(t.BytesSent)),
      row('rl', 'Dropped by rate limit', 'Inbound packets dropped by the per-IP rate limiter', warnIf(t.RateLimited, t.RateLimited > 0)),
      row('unh', 'Unrecognised', 'Packets that no protocol handler accepted: neither valid discv5 nor discv4', num(t.Unhandled)),
      row('err', 'Socket errors', 'Send / receive errors reported by the socket', { t: num(t.SendErrors) + ' / ' + num(t.ReceiveErrors), cls: t.SendErrors + t.ReceiveErrors > 0 ? 'ov-warn' : '' })
    ];
    if (c.Discv4) {
      traffic.push(row('v4', 'discv4 received / sent', 'Packets handled by the discv4 handler', num(t.Discv4Received) + ' / ' + num(t.Discv4Sent)));
      traffic.push(row('v4exp', 'discv4 expired', 'discv4 packets rejected because their expiration time had passed (clock skew or replay)', num(t.Discv4Expired), { sub: true }));
    }
    panels.push({ key: 'traffic', title: 'Network traffic', note: 'since start', head: null, rows: traffic });

    var cfg = [];
    c.Sockets.forEach(function (sock, i) {
      cfg.push(row('sock' + i, 'Listening on', 'Local address the UDP socket is bound to. This is not the advertised address: see the endpoints of the record above.', { t: sock.Addr, cls: 'ov-mono' }));
      cfg.push(row('fam' + i, 'Socket family', 'Address families this socket can talk to', sock.Family + (c.Sockets.length > 1 ? ' \u00b7 ' + sock.Layers : ''), { sub: true }));
    });
    var ipd = d.IPDiscovery;
    var pinned = [c.IPv4Pinned ? 'IPv4' : '', c.IPv6Pinned ? 'IPv6' : ''].filter(Boolean).join(' + ');
    cfg.push(row('ipd', 'Address discovery', 'Whether the advertised address follows what peers report seeing in their PONGs. An address set explicitly on the command line is pinned and never changed.',
      (ipd ? 'on' : 'off') + (pinned ? ' \u00b7 ' + pinned + ' pinned' : '')));
    if (ipd) {
      cfg.push(row('ipd4', 'IPv4 reports', 'Address reports from peers, and the address they agree on once enough distinct peers reported it', num(ipd.ReportsIPv4) + (ipd.ConsensusIPv4 ? ' \u00b7 ' + ipd.ConsensusIPv4 : ' \u00b7 no consensus'), { sub: true }));
      cfg.push(row('ipd6', 'IPv6 reports', '', num(ipd.ReportsIPv6) + (ipd.ConsensusIPv6 ? ' \u00b7 ' + ipd.ConsensusIPv6 : ' \u00b7 no consensus'), { sub: true }));
    }
    cfg.push(row('cap', 'Pool capacity', 'Maximum nodes in each layer\u2019s active pool, and per IP address', num(c.MaxActiveNodes) + ' \u00b7 ' + num(c.MaxNodesPerIP) + ' per IP'));
    cfg.push(row('live', 'Liveness rule', 'A node counts as live if heard from within this time and with fewer than this many consecutive unanswered pings', goDuration(c.MaxNodeAge) + ' \u00b7 ' + c.MaxFailures + ' failures'));
    cfg.push(row('ping', 'Ping interval', 'How often a sample of each pool is pinged', goDuration(c.PingInterval)));
    if (c.Discv5) cfg.push(row('sess', 'Session limit / lifetime', 'discv5 session cache capacity per identity, and how long a session is kept', num(c.MaxSessions) + ' \u00b7 ' + goDuration(c.SessionLifetime)));
    cfg.push(row('dbtx', 'Database transactions', 'Write transactions on the node database since start', num(d.Storage.Transactions)));
    cfg.push(row('dbconn', 'Database connections', 'Open connections to the node database', num(d.Storage.OpenConnections), { sub: true }));
    panels.push({ key: 'config', title: 'Configuration', note: '', head: null, rows: cfg });

    return panels;
  }

  function build(d) {
    var layers = d.Layers.map(function (l) { return buildLayer(l, d); });
    return {
      running: !!d.Running,
      chips: buildChips(d),
      identities: buildIdentities(d),
      insights: buildInsights(d, layers),
      tiles: buildTiles(d),
      layers: layers,
      outcome: buildOutcome(d),
      panels: buildPanels(d)
    };
  }

  /* ---------- binding in place ---------- */

  /* Brings an observableArray of bound objects in line with a list of
     descriptions. While the keys are unchanged the existing objects are
     updated, so their DOM stays; otherwise the array is rebuilt. */
  function sync(target, items, make, update) {
    var current = target();
    var same = current.length === items.length && current.every(function (vm, i) { return vm.key === items[i].key; });
    if (same) {
      current.forEach(function (vm, i) { update(vm, items[i]); });
      return;
    }
    target(items.map(function (item) {
      var vm = make(item);
      update(vm, item);
      return vm;
    }));
  }

  function set(observable, value) {
    if (observable() !== value) observable(value);
  }

  function setJSON(observable, value) {
    if (JSON.stringify(observable()) !== JSON.stringify(value)) observable(value);
  }

  function makeRow(r) {
    return { key: r.key, label: r.label, sub: r.sub, tip: ko.observable(''), cells: ko.observable([]) };
  }

  function updateRow(vm, r) {
    set(vm.tip, r.tip);
    setJSON(vm.cells, r.cells);
  }

  function makeSection(s) {
    return { key: s.key, title: s.title, note: s.note || '', head: s.head, rows: ko.observableArray([]) };
  }

  function updateSection(vm, s) {
    sync(vm.rows, s.rows, makeRow, updateRow);
  }

  function makeBar(b) {
    return { key: b.key, label: b.label, tip: ko.observable(''), mark: ko.observable(''), text: ko.observable(''), width: ko.observable('0%') };
  }

  function updateBar(vm, b) {
    set(vm.tip, b.tip);
    set(vm.mark, b.mark);
    set(vm.text, b.text);
    set(vm.width, b.width);
  }

  function makeSegment(f) {
    return { key: f.key, label: f.label, slot: 'ov-slot-' + f.slot, tip: ko.observable(''), text: ko.observable(''), width: ko.observable('0%') };
  }

  function makeFact(f) {
    return { key: f.key, label: f.label, tip: ko.observable(''), value: ko.observable(''), copy: ko.observable(''), cls: ko.observable('') };
  }

  function updateFact(vm, f) {
    set(vm.tip, f.tip);
    set(vm.value, f.value);
    set(vm.copy, f.copy);
    set(vm.cls, f.cls);
  }

  function makeRecord(r) {
    return { key: r.key, label: r.label, kind: r.kind, hint: r.hint, path: r.path, value: ko.observable('') };
  }

  function makeIdentity(id) {
    return { key: id.key, title: id.title, facts: ko.observableArray([]), records: ko.observableArray([]) };
  }

  function updateIdentity(vm, id) {
    sync(vm.facts, id.facts, makeFact, updateFact);
    sync(vm.records, id.records, makeRecord, function (rvm, r) { set(rvm.value, r.value); });
  }

  function makeTile(t) {
    return {
      // A chart tile is one that has a chart label, not one whose series is
      // already filled: the history is empty until two samples exist, and the
      // tile is built once.
      key: t.key, label: t.label, unit: t.unit, hasChart: !!t.chartLabel, hasMeter: t.meter !== undefined,
      tip: ko.observable(''), value: ko.observable(''), cls: ko.observable(''), sub: ko.observable(''),
      series: ko.observable([]), chartLabel: ko.observable(''), meter: ko.observable('0%')
    };
  }

  function updateTile(vm, t) {
    set(vm.tip, t.tip);
    set(vm.value, t.value);
    set(vm.cls, t.cls);
    set(vm.sub, t.sub);
    set(vm.chartLabel, t.chartLabel);
    setJSON(vm.series, t.series || []);
    if (vm.hasMeter) set(vm.meter, (Math.min(1, t.meter) * 100).toFixed(1) + '%');
  }

  var STATE_SECTIONS = ['chain', 'pool', 'serve'];

  function makeStep(step) {
    return { key: step.key, label: step.label, tip: step.tip, text: ko.observable(''), width: ko.observable('0%'), cls: ko.observable('') };
  }

  function updateStep(vm, step) {
    set(vm.text, step.text);
    set(vm.width, step.width);
    set(vm.cls, step.cls);
  }

  function makeLayer(l) {
    var vm = {
      key: l.key, name: l.name, nodesUrl: l.nodesUrl,
      verdict: ko.observable({ level: 'idle', label: '', text: '' }), funnel: ko.observableArray([]),
      sections: ko.observableArray([]), family: ko.observableArray([]),
      clients: ko.observableArray([]), clientsEmpty: ko.observable(false), forks: ko.observableArray([]),
      schedule: ko.observableArray([]), scheduleTitle: ko.observable('')
    };
    /* What the pool is, and what has happened to it since start. */
    vm.state = ko.pureComputed(function () {
      return vm.sections().filter(function (sec) { return STATE_SECTIONS.indexOf(sec.key) >= 0; });
    });
    vm.activity = ko.pureComputed(function () {
      return vm.sections().filter(function (sec) { return STATE_SECTIONS.indexOf(sec.key) < 0; });
    });
    return vm;
  }

  function updateLayer(vm, l) {
    setJSON(vm.verdict, l.verdict);
    sync(vm.funnel, l.funnel, makeStep, updateStep);
    sync(vm.sections, l.sections, makeSection, updateSection);
    sync(vm.family, l.family, makeSegment, function (svm, f) {
      set(svm.tip, f.tip);
      set(svm.text, f.text);
      set(svm.width, f.width);
    });
    sync(vm.clients, l.clients, makeBar, updateBar);
    set(vm.clientsEmpty, l.clientsEmpty);
    sync(vm.forks, l.forks, makeBar, updateBar);
    sync(vm.schedule, l.schedule, function (f) {
      return { key: f.key, name: f.name, digest: f.digest, activation: f.activation, when: f.when, state: ko.observable(''), rel: ko.observable('') };
    }, function (fvm, f) {
      set(fvm.state, f.state);
      set(fvm.rel, f.rel);
    });
    set(vm.scheduleTitle, l.scheduleTitle);
  }

  /* ---------- sparkline ---------- */

  var SPARK_W = 200;
  var SPARK_H = 36;
  var SPARK_PAD = 3;

  function sparkGeometry(series) {
    var max = Math.max.apply(null, series);
    var min = Math.min.apply(null, series);
    /* Rates are drawn from zero; a gauge that never comes near zero is drawn
       over its own range so that small changes stay visible. */
    if (min < max * 0.5 || max === 0) min = 0;
    var range = max - min || 1;
    var step = series.length > 1 ? SPARK_W / (series.length - 1) : 0;
    return series.map(function (v, i) {
      return [i * step, SPARK_H - SPARK_PAD - (v - min) / range * (SPARK_H - 2 * SPARK_PAD)];
    });
  }

  function formatPoint(value, unit) {
    var text = value >= 100 || value % 1 === 0 ? Math.round(value).toLocaleString('en-US') : value.toFixed(1);
    return text + unit;
  }

  /* spark: { series: observable, unit: string, label: observable }. Draws a
     line with a soft area and a marker on the latest point, and shows the
     value under the pointer. */
  ko.bindingHandlers.spark = {
    init: function (element, valueAccessor) {
      var opts = valueAccessor();
      element.innerHTML =
        '<svg viewBox="0 0 ' + SPARK_W + ' ' + SPARK_H + '" preserveAspectRatio="none" aria-hidden="true">' +
        '<path class="ov-spark-area"></path><path class="ov-spark-line"></path></svg>' +
        '<span class="ov-spark-dot"></span><span class="ov-spark-cursor"></span><span class="ov-spark-tip"></span>';
      var cursor = element.querySelector('.ov-spark-cursor');
      var tip = element.querySelector('.ov-spark-tip');

      element.addEventListener('mousemove', function (e) {
        var series = ko.unwrap(opts.series);
        if (series.length < 2) return;
        var rect = element.getBoundingClientRect();
        var idx = Math.round((e.clientX - rect.left) / rect.width * (series.length - 1));
        idx = Math.max(0, Math.min(series.length - 1, idx));
        var ago = (series.length - 1 - idx) * element._ovInterval;
        var x = idx / (series.length - 1) * 100;
        cursor.style.left = x + '%';
        cursor.style.display = 'block';
        tip.textContent = formatPoint(series[idx], opts.unit) + ' \u00b7 ' + (ago === 0 ? 'now' : duration(ago) + ' ago');
        tip.style.display = 'block';
        tip.style.left = Math.max(0, Math.min(rect.width - tip.offsetWidth, x / 100 * rect.width - tip.offsetWidth / 2)) + 'px';
      });
      element.addEventListener('mouseleave', function () {
        cursor.style.display = 'none';
        tip.style.display = 'none';
      });
    },
    update: function (element, valueAccessor, allBindings, viewModel, bindingContext) {
      var opts = valueAccessor();
      var series = ko.unwrap(opts.series);
      var label = ko.unwrap(opts.label);
      var dot = element.querySelector('.ov-spark-dot');
      element._ovInterval = bindingContext.$root.interval;
      element.classList.toggle('ov-spark-empty', series.length < 2);
      element.setAttribute('role', 'img');
      element.setAttribute('aria-label', series.length < 2 ? label + ': collecting data' : label + ', latest ' + formatPoint(series[series.length - 1], opts.unit));
      if (series.length < 2) return;

      var points = sparkGeometry(series);
      var line = points.map(function (p, i) { return (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1); }).join(' ');
      element.querySelector('.ov-spark-line').setAttribute('d', line);
      element.querySelector('.ov-spark-area').setAttribute('d', line + ' L' + SPARK_W + ' ' + SPARK_H + ' L0 ' + SPARK_H + ' Z');
      var last = points[points.length - 1];
      dot.style.top = (last[1] / SPARK_H * 100) + '%';
    }
  };

  /* ---------- page ---------- */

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
    if (!el || !el.getAttribute('data-copy')) return;
    e.preventDefault();
    copyText(el.getAttribute('data-copy')).then(function () {
      el.classList.add('ov-copied');
      setTimeout(function () { el.classList.remove('ov-copied'); }, 1200);
    }).catch(function (err) {
      console.error('Failed to copy:', err);
    });
  }

  function PageViewModel(url, interval) {
    var self = this;
    var loadedAt = 0;
    var failed = false;
    var tick = ko.observable(0);

    self.interval = interval;
    self.running = ko.observable(true);
    self.chips = ko.observableArray([]);
    self.identities = ko.observableArray([]);
    self.tiles = ko.observableArray([]);
    self.layers = ko.observableArray([]);
    self.panels = ko.observableArray([]);
    self.insights = ko.observableArray([]);
    self.outcome = ko.observableArray([]);
    self.servingPanels = ko.pureComputed(function () {
      return self.panels().filter(function (panel) { return panel.key === 'serving'; });
    });
    self.otherPanels = ko.pureComputed(function () {
      return self.panels().filter(function (panel) { return panel.key !== 'serving'; });
    });
    self.statusText = ko.pureComputed(function () { return self.running() ? 'Online' : 'Not started'; });
    self.updatedText = ko.pureComputed(function () {
      tick();
      var age = Math.floor((Date.now() - loadedAt) / 1000);
      return (failed ? 'refresh failed \u00b7 ' : '') + 'updated ' + (age < 2 ? 'just now' : duration(age) + ' ago');
    });
    self.stale = ko.pureComputed(function () {
      tick();
      return failed || Date.now() - loadedAt > 3 * REFRESH_INTERVAL;
    });

    self.loadData = function (data) {
      var view = build(data);
      loadedAt = Date.now();
      failed = false;
      set(self.running, view.running);
      sync(self.chips, view.chips, function (c) {
        return { key: c.key, k: c.k, v: ko.observable(''), tip: ko.observable('') };
      }, function (vm, c) {
        set(vm.v, c.v);
        set(vm.tip, c.tip);
      });
      sync(self.identities, view.identities, makeIdentity, updateIdentity);
      sync(self.tiles, view.tiles, makeTile, updateTile);
      sync(self.layers, view.layers, makeLayer, updateLayer);
      sync(self.panels, view.panels, makeSection, updateSection);
      sync(self.insights, view.insights, function (i) {
        return { key: i.key, level: ko.observable(''), title: ko.observable(''), text: ko.observable('') };
      }, function (vm, i) {
        set(vm.level, i.level);
        set(vm.title, i.title);
        set(vm.text, i.text);
      });
      sync(self.outcome, view.outcome, function (part) {
        return { key: part.key, label: part.label, slot: part.slot, tip: part.tip, text: ko.observable(''), width: ko.observable('0%') };
      }, function (vm, part) {
        set(vm.text, part.text);
        set(vm.width, part.width);
      });
      tick(tick() + 1);
    };

    self.refresh = function () {
      fetch(url)
        .then(function (response) {
          if (!response.ok) throw new Error('HTTP ' + response.status);
          return response.json();
        })
        .then(self.loadData)
        .catch(function (err) {
          failed = true;
          tick(tick() + 1);
          console.error('Error fetching overview data:', err);
        });
    };

    self.tick = function () { tick(tick() + 1); };
  }

  /* opts: { url, container, data } */
  function start(opts) {
    var container = opts.container;
    var viewModel = new PageViewModel(opts.url, opts.data.History.Interval);

    viewModel.loadData(opts.data);
    ko.applyBindings(viewModel, container);
    container.classList.remove('ov-unbound');
    container.addEventListener('click', onCopyClick);

    setInterval(viewModel.tick, 1000);
    setInterval(viewModel.refresh, REFRESH_INTERVAL);

    return viewModel;
  }

  return {
    start: start,
    build: build
  };
})();
