package handlers

import (
	"encoding/json"
	"net/http"

	v5node "github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/ethpandaops/bootnodoor/enode"
	"github.com/ethpandaops/bootnodoor/webui/server"
)

// localNodeForLayer returns the local node for the ?layer= query param: the EL
// or CL identity (nil if that layer isn't running), or the primary identity when
// no specific layer is requested.
func (fh *FrontendHandler) localNodeForLayer(r *http.Request) *v5node.Node {
	switch r.URL.Query().Get("layer") {
	case "el":
		return fh.bootnodeService.ELLocalNode()
	case "cl":
		return fh.bootnodeService.CLLocalNode()
	default:
		return fh.bootnodeService.LocalNode()
	}
}

// ENR serves the local ENR as plain text. Use ?layer=el|cl to select an
// identity, and ?generic=1 for the fork-stripped record to put in static
// bootnode lists.
func (fh *FrontendHandler) ENR(w http.ResponseWriter, r *http.Request) {
	localNode := fh.localNodeForLayer(r)
	if localNode == nil {
		http.Error(w, "no ENR for the requested layer", http.StatusNotFound)
		return
	}

	var localENR string
	var err error
	if r.URL.Query().Get("generic") == "1" {
		localENR, err = fh.bootnodeService.GenericENR(localNode)
	} else {
		localENR, err = localNode.Record().EncodeBase64()
	}
	if err != nil {
		http.Error(w, "Failed to encode ENR", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(localENR))
}

// ELENR serves the EL ENR with the CL-only eth2 field removed, as plain text.
// This is the record to give EL clients, some of which reject an ENR carrying
// eth2.
func (fh *FrontendHandler) ELENR(w http.ResponseWriter, r *http.Request) {
	enrStr, err := fh.bootnodeService.ELENR()
	if err != nil {
		http.Error(w, "no EL ENR: this bootnode serves CL only", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(enrStr))
}

// CLENR serves the CL ENR with the EL-only eth field removed, as plain text.
func (fh *FrontendHandler) CLENR(w http.ResponseWriter, r *http.Request) {
	enrStr, err := fh.bootnodeService.CLENR()
	if err != nil {
		http.Error(w, "no CL ENR: this bootnode serves EL only", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(enrStr))
}

// Enode serves the local enode URL. enode:// is EL/discv4-only, so it reflects
// the EL identity; a CL-only bootnode has no enode (CL peers use the ENR).
func (fh *FrontendHandler) Enode(w http.ResponseWriter, r *http.Request) {
	localNode := fh.bootnodeService.ELLocalNode()
	if localNode == nil {
		http.Error(w, "no enode: this bootnode serves CL only (use /enr)", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(localEnode(localNode)))
}

// Overview renders the overview page, or its data as JSON for ?ajax=1.
func (fh *FrontendHandler) Overview(w http.ResponseWriter, r *http.Request) {
	pageData := fh.getOverviewPageData()

	if r.URL.Query().Get("ajax") == "1" {
		w.Header().Set("Content-Type", "application/json")

		if err := json.NewEncoder(w).Encode(pageData); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}

		return
	}

	templateFiles := server.LayoutTemplateFiles
	templateFiles = append(templateFiles, "overview/overview.html")
	pageTemplate := server.GetTemplate(templateFiles...)
	data := server.InitPageData(r, "overview", "/", "Overview", templateFiles)
	data.SetBootnodeStatus(fh.bootnodeService.ELTable() != nil, fh.bootnodeService.CLTable() != nil)
	data.Data = pageData

	w.Header().Set("Content-Type", "text/html")

	if server.HandleTemplateError(w, r, "overview.go", "Overview", "", pageTemplate.ExecuteTemplate(w, "layout", data)) != nil {
		return
	}
}

// localEnode returns the enode:// URL of a local identity. A bootnode serves no
// RLPx, so it advertises tcp=0 and carries the discovery (UDP) port in
// ?discport= (enode://…@ip:0?discport=…).
func localEnode(localNode *v5node.Node) string {
	en := &enode.Enode{
		PublicKey: localNode.PublicKey(),
		IP:        localNode.IP(),
		TCP:       0,
		UDP:       localNode.UDPPort(),
	}

	return en.String()
}
