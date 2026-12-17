package handlers

import (
	"net/http"
	"time"

	"github.com/ethpandaops/bootnodoor/nodes"
)

// CLNodes handles the CL nodes page and its AJAX refresh (?ajax=1).
func (fh *FrontendHandler) CLNodes(w http.ResponseWriter, r *http.Request) {
	clTable := fh.bootnodeService.CLTable()
	if clTable == nil {
		http.Error(w, "CL table not configured", http.StatusNotImplemented)
		return
	}

	// Get current fork digest from CL config
	currentForkDigest := ""

	var forkScoringInfo *nodes.ForkScoringInfo

	if clConfig := fh.bootnodeService.CLConfig(); clConfig != nil {
		currentDigest := clConfig.GetCurrentForkDigest()
		currentForkDigest = "0x" + currentDigest.String()

		forkScoringInfo = &nodes.ForkScoringInfo{
			CurrentForkDigest:  [4]byte(currentDigest),
			PreviousForkDigest: [4]byte(clConfig.GetPreviousForkDigest()),
			GenesisForkDigest:  [4]byte(clConfig.GetGenesisForkDigest()),
			// TODO: Add grace period support - for now we don't have access to it
			GracePeriodEnd: time.Time{},
		}
	}

	pageData := fh.newNodeListPageData(layerCL, clTable, currentForkDigest, forkScoringInfo)
	fh.serveNodeList(w, r, pageData, "Consensus Layer Nodes")
}
