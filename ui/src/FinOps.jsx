import React from "react";
import Dashboard from "../../finops/src/Dashboard.jsx";
import dashboardStyles from "../../finops/src/styles.css?inline";
import ResourceOcid from "./ResourceOcid.jsx";
import { directFinopsPresets } from "./data.js";

const scopedStyles = `@scope (.finops-content) { ${dashboardStyles} }`;

import SavedFilters from "./SavedFilters.jsx";
export default function FinOps({ endpoint,savedKey }) {
  return <>
    <style>{scopedStyles}</style>
    <Dashboard savedKey={savedKey} FilterPresets={SavedFilters} embedded native directPresets={directFinopsPresets()} endpointPath={endpoint} OcidLabel={ResourceOcid} />
  </>;
}
