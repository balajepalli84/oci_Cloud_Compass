import React from "react";
import Dashboard from "../../finops/src/Dashboard.jsx";
import dashboardStyles from "../../finops/src/styles.css?inline";
import ResourceOcid from "./ResourceOcid.jsx";

const scopedStyles = `@scope (.finops-content) { ${dashboardStyles} }`;

export default function FinOps({ endpoint }) {
  return <>
    <style>{scopedStyles}</style>
    <Dashboard embedded native endpointPath={endpoint} OcidLabel={ResourceOcid} />
  </>;
}
